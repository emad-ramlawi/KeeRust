//! Tiny XML DOM used for the KDBX inner XML document.
//!
//! Protected values are decrypted/encrypted with the inner random stream in *document order*
//! while parsing/serializing, which is exactly what the KDBX format requires.

use base64::Engine;
use quick_xml::escape::{escape, resolve_predefined_entity};
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer, XmlVersion};
use std::borrow::Cow;
use zeroize::Zeroize;

use crate::crypto::InnerStream;
use crate::error::{Error, Result};

#[derive(Clone, Debug, Default)]
/// An XML element. Decrypted text is wiped from memory when the node is dropped.
pub struct Node {
    /// Element name.
    pub name: String,
    /// Attributes in document order.
    pub attrs: Vec<(String, String)>,
    /// Child elements in document order.
    pub children: Vec<Node>,
    /// Text content (empty for elements with children).
    pub text: String,
    /// For protected values: the decrypted raw bytes (text holds the lossy UTF-8 form).
    pub raw: Option<Vec<u8>>,
    /// Value is protected (Protected="True" / ProtectInMemory="True").
    pub protect: bool,
}

/// The DOM holds decrypted values while loading/saving; wipe them when it is dropped.
impl Drop for Node {
    fn drop(&mut self) {
        self.text.zeroize();
        if let Some(r) = &mut self.raw {
            r.zeroize();
        }
    }
}

impl Node {
    /// Empty element.
    pub fn new(name: &str) -> Node {
        Node::text(name, String::new())
    }
    /// Element with text content.
    pub fn text(name: &str, text: impl Into<String>) -> Node {
        Node { name: name.to_string(), attrs: vec![], children: vec![], text: text.into(), raw: None, protect: false }
    }
    /// Value of the attribute `name`.
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    /// Builder: add an attribute.
    pub fn with_attr(mut self, k: &str, v: &str) -> Node {
        self.attrs.push((k.to_string(), v.to_string()));
        self
    }
    /// First child element called `name`.
    pub fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }
    /// All child elements called `name`.
    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }
    /// Text of the first child called `name`.
    pub fn child_text(&self, name: &str) -> Option<&str> {
        self.child(name).map(|c| c.text.as_str())
    }
    /// Append a child element with text content.
    pub fn add(&mut self, name: &str, text: impl Into<String>) {
        self.children.push(Node::text(name, text));
    }
}

fn utf8(n: &[u8]) -> String {
    String::from_utf8_lossy(n).into_owned()
}

/// Drop characters that XML 1.0 does not allow (KeePassXC does the same before writing),
/// otherwise a stray control character would make the file unreadable for other clients.
fn xml10_safe(s: &str) -> Cow<'_, str> {
    let allowed = |c: char| matches!(c, '\t' | '\n' | '\r') || (c >= ' ' && c != '\u{FFFE}' && c != '\u{FFFF}');
    if s.chars().all(allowed) {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(s.chars().filter(|c| allowed(*c)).collect())
    }
}

/// Maximum element nesting accepted by [`parse`] (allows about 240 levels of nested groups).
const MAX_DEPTH: usize = 256;

/// Parse an XML document, decrypting protected values with `stream`.
pub fn parse(xml: &[u8], mut stream: Option<&mut InnerStream>) -> Result<Node> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(false);
    reader.config_mut().expand_empty_elements = true;
    let mut buf = Vec::new();
    let mut stack: Vec<Node> = vec![Node::new("#document")];
    loop {
        match reader.read_event_into(&mut buf)? {
            Event::Start(e) => {
                // Real databases nest a few dozen levels at most; refuse pathological files instead
                // of overflowing the stack in the recursive model code.
                if stack.len() > MAX_DEPTH {
                    return Err(Error::Xml("XML nesting is too deep".into()));
                }
                let mut n = Node::new(&utf8(e.name().as_ref()));
                for a in e.attributes().flatten() {
                    let k = utf8(a.key.as_ref());
                    let v = a.normalized_value(XmlVersion::Implicit1_0).map_err(|e| Error::Xml(e.to_string()))?.into_owned();
                    n.attrs.push((k, v));
                }
                stack.push(n);
            }
            Event::End(_) => {
                let mut n = stack.pop().ok_or_else(|| Error::Xml("unbalanced XML".into()))?;
                let is_protected = n.attr("Protected").map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false);
                let in_memory = n.attr("ProtectInMemory").map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false);
                if is_protected {
                    n.protect = true;
                    let mut data = base64::engine::general_purpose::STANDARD
                        .decode(n.text.trim().as_bytes())
                        .map_err(|_| Error::Xml("invalid base64 in protected value".into()))?;
                    match stream.as_deref_mut() {
                        Some(s) => s.apply(&mut data),
                        None => return Err(Error::Xml("protected value without stream".into())),
                    }
                    n.text = String::from_utf8_lossy(&data).into_owned();
                    n.raw = Some(data);
                    n.attrs.retain(|(k, _)| k != "Protected");
                } else if in_memory {
                    n.protect = true;
                    n.attrs.retain(|(k, _)| k != "ProtectInMemory");
                }
                if !n.children.is_empty() && n.text.trim().is_empty() {
                    n.text.clear();
                }
                stack.last_mut().ok_or_else(|| Error::Xml("unbalanced XML".into()))?.children.push(n);
            }
            Event::Text(t) => {
                let s = t.xml10_content().map_err(|e| Error::Xml(e.to_string()))?;
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&s);
                }
            }
            // Only character references and the five predefined entities exist in KeePass XML.
            // Anything else (custom or external entities) is an error: never expanded or fetched.
            Event::GeneralRef(r) => {
                let name = r.decode().map_err(|e| Error::Xml(e.to_string()))?;
                let mut tmp = [0u8; 4];
                let s = match r.resolve_char_ref()? {
                    Some(c) => &*c.encode_utf8(&mut tmp),
                    None => resolve_predefined_entity(&name).ok_or_else(|| Error::Xml(format!("unknown XML entity &{name};")))?,
                };
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(s);
                }
            }
            Event::CData(t) => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&String::from_utf8_lossy(&t));
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    let mut doc = stack.pop().ok_or_else(|| Error::Xml("empty XML".into()))?;
    if !stack.is_empty() {
        return Err(Error::Xml("unexpected end of XML".into()));
    }
    std::mem::take(&mut doc.children).into_iter().next().ok_or_else(|| Error::Xml("no root element".into()))
}

/// Serialize a DOM. If `stream` is given, protected values are encrypted (Protected="True"),
/// otherwise they are written in plain text with ProtectInMemory="True" (plain XML export).
pub fn serialize(root: &Node, mut stream: Option<&mut InnerStream>) -> Result<Vec<u8>> {
    let mut w = Writer::new_with_indent(Vec::new(), b'\t', 1);
    w.write_event(Event::Decl(BytesDecl::new("1.0", Some("utf-8"), Some("yes"))))?;
    write_node(&mut w, root, &mut stream)?;
    let mut out = w.into_inner();
    out.push(b'\n');
    Ok(out)
}

fn write_node(w: &mut Writer<Vec<u8>>, n: &Node, stream: &mut Option<&mut InnerStream>) -> Result<()> {
    let mut start = BytesStart::new(n.name.as_str());
    for (k, v) in &n.attrs {
        start.push_attribute((k.as_str(), xml10_safe(v).as_ref()));
    }
    let mut text: Cow<'_, str> = xml10_safe(&n.text);
    if n.protect {
        match stream.as_deref_mut() {
            Some(s) => {
                let mut data = zeroize::Zeroizing::new(n.raw.clone().unwrap_or_else(|| text.as_bytes().to_vec()));
                s.apply(&mut data);
                text = Cow::Owned(base64::engine::general_purpose::STANDARD.encode(&data[..]));
                start.push_attribute(("Protected", "True"));
            }
            None => start.push_attribute(("ProtectInMemory", "True")),
        }
    }
    if n.children.is_empty() && text.is_empty() {
        w.write_event(Event::Empty(start))?;
        return Ok(());
    }
    w.write_event(Event::Start(start))?;
    if !n.children.is_empty() {
        for c in &n.children {
            write_node(w, c, stream)?;
        }
    } else {
        // Escape CR as a character reference (like Qt), otherwise XML end-of-line normalization
        // would turn it into LF when the file is read back.
        let escaped = escape(text).replace('\r', "&#13;");
        w.write_event(Event::Text(BytesText::from_escaped(escaped)))?;
    }
    w.write_event(Event::End(BytesEnd::new(n.name.as_str())))?;
    Ok(())
}
