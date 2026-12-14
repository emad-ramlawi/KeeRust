//! Tiny XML DOM used for the KDBX inner XML document.
//!
//! Protected values are decrypted/encrypted with the inner random stream in *document order*
//! while parsing/serializing, which is exactly what the KDBX format requires.

use base64::Engine;
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};

use crate::crypto::InnerStream;
use crate::error::{Error, Result};

#[derive(Clone, Debug, Default)]
pub struct Node {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Node>,
    pub text: String,
    /// For protected values: the decrypted raw bytes (text holds the lossy UTF-8 form).
    pub raw: Option<Vec<u8>>,
    /// Value is protected (Protected="True" / ProtectInMemory="True").
    pub protect: bool,
}

impl Node {
    pub fn new(name: &str) -> Node {
        Node { name: name.to_string(), ..Default::default() }
    }
    pub fn text(name: &str, text: impl Into<String>) -> Node {
        Node { name: name.to_string(), text: text.into(), ..Default::default() }
    }
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    pub fn with_attr(mut self, k: &str, v: &str) -> Node {
        self.attrs.push((k.to_string(), v.to_string()));
        self
    }
    pub fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }
    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }
    pub fn child_text(&self, name: &str) -> Option<&str> {
        self.child(name).map(|c| c.text.as_str())
    }
    pub fn push(&mut self, n: Node) -> &mut Node {
        self.children.push(n);
        self.children.last_mut().unwrap()
    }
    pub fn add(&mut self, name: &str, text: impl Into<String>) {
        self.children.push(Node::text(name, text));
    }
}

fn local_name(n: &[u8]) -> String {
    String::from_utf8_lossy(n).into_owned()
}

/// Parse an XML document, decrypting protected values with `stream`.
pub fn parse(xml: &[u8], mut stream: Option<&mut InnerStream>) -> Result<Node> {
    let mut reader = Reader::from_reader(xml);
    reader.trim_text(false);
    reader.expand_empty_elements(true);
    let mut buf = Vec::new();
    let mut stack: Vec<Node> = vec![Node::new("#document")];
    loop {
        match reader.read_event_into(&mut buf)? {
            Event::Start(e) => {
                let mut n = Node::new(&local_name(e.name().as_ref()));
                for a in e.attributes().flatten() {
                    let k = local_name(a.key.as_ref());
                    let v = a.unescape_value().map_err(|e| Error::Xml(e.to_string()))?.into_owned();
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
                let s = t.unescape().map_err(|e| Error::Xml(e.to_string()))?;
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&s);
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
    let doc = stack.pop().ok_or_else(|| Error::Xml("empty XML".into()))?;
    if !stack.is_empty() {
        return Err(Error::Xml("unexpected end of XML".into()));
    }
    doc.children.into_iter().find(|c| !c.name.starts_with('#')).ok_or_else(|| Error::Xml("no root element".into()))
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
        start.push_attribute((k.as_str(), v.as_str()));
    }
    let mut text = n.text.clone();
    if n.protect {
        match stream.as_deref_mut() {
            Some(s) => {
                let mut data = n.raw.clone().unwrap_or_else(|| n.text.as_bytes().to_vec());
                s.apply(&mut data);
                text = base64::engine::general_purpose::STANDARD.encode(&data);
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
        w.write_event(Event::Text(BytesText::new(&text)))?;
    }
    w.write_event(Event::End(BytesEnd::new(n.name.as_str())))?;
    Ok(())
}
