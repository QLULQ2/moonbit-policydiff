///|
/// All numeric ranges are inclusive. Int64 avoids overflow at the IPv4 limit.
#derive(Eq, Debug)
pub(all) struct Span {
  lo : Int64
  hi : Int64
}

///|
#derive(Eq, Debug)
pub(all) enum Protocol {
  Tcp
  Udp
}

///|
#derive(Eq, Debug)
pub(all) enum ProtocolMatch {
  Only(Protocol)
  Both
}

///|
#derive(Eq, Debug)
pub(all) enum Action {
  Allow
  Deny
}

///|
#derive(Eq, Debug)
pub(all) struct Domain {
  src : Span
  dst : Span
  sport : Span
  dport : Span
}

///|
#derive(Eq, Debug)
pub(all) struct Rule {
  id : String
  src : Span
  dst : Span
  sport : Span
  dport : Span
  protocol : ProtocolMatch
  action : Action
}

///|
#derive(Eq, Debug)
pub(all) struct Policy {
  rules : Array[Rule]
  default_action : Action
}

///|
#derive(Eq, Debug)
pub(all) struct Packet {
  src : Int64
  dst : Int64
  sport : Int64
  dport : Int64
  protocol : Protocol
}

///|
#derive(Eq, Debug)
pub(all) struct Trace {
  action : Action
  // None means the default action; rule positions are one-based.
  rule_id : String?
  position : Int32?
}

///|
pub suberror InputError {
  Invalid(String)
}

///|
fn valid_span(s : Span, max : Int64) -> Bool {
  s.lo >= 0L && s.lo <= s.hi && s.hi <= max
}

///|
fn validate_domain(d : Domain) -> Unit raise InputError {
  if !valid_span(d.src, 4294967295L) ||
    !valid_span(d.dst, 4294967295L) ||
    !valid_span(d.sport, 65535L) ||
    !valid_span(d.dport, 65535L) {
    raise Invalid("invalid address or port interval")
  }
}

///|
fn validate_policy(p : Policy) -> Unit raise InputError {
  let seen : Map[String, Bool] = Map([])
  for r in p.rules {
    validate_domain({ src: r.src, dst: r.dst, sport: r.sport, dport: r.dport, })
    if r.id == "" || seen.contains(r.id) {
      raise Invalid("empty or duplicate rule id: \{r.id}")
    }
    seen[r.id] = true
  }
}

///|
pub fn full_domain() -> Domain {
  {
    src: { lo: 0L, hi: 4294967295L, },
    dst: { lo: 0L, hi: 4294967295L, },
    sport: { lo: 0L, hi: 65535L, },
    dport: { lo: 0L, hi: 65535L, },
  }
}

///|
fn in_span(x : Int64, s : Span) -> Bool {
  x >= s.lo && x <= s.hi
}

///|
fn protocol_matches(m : ProtocolMatch, p : Protocol) -> Bool {
  match m {
    Both => true
    Only(q) => q == p
  }
}

// Deliberately uses no intersection, subtraction, or compiled regions.

///|
fn matches(r : Rule, p : Packet) -> Bool {
  protocol_matches(r.protocol, p.protocol) &&
  in_span(p.src, r.src) &&
  in_span(p.dst, r.dst) &&
  in_span(p.sport, r.sport) &&
  in_span(p.dport, r.dport)
}

///|
fn interpret_unchecked(policy : Policy, packet : Packet) -> Trace {
  for i, rule in policy.rules {
    if matches(rule, packet) {
      return {
        action: rule.action,
        rule_id: Some(rule.id),
        position: Some(i + 1),
      }
    }
  }
  { action: policy.default_action, rule_id: None, position: None, }
}

///|
pub fn interpret(policy : Policy, packet : Packet) -> Trace raise InputError {
  validate_policy(policy)
  if !in_span(packet.src, full_domain().src) ||
    !in_span(packet.dst, full_domain().dst) ||
    !in_span(packet.sport, full_domain().sport) ||
    !in_span(packet.dport, full_domain().dport) {
    raise Invalid("packet outside IPv4/port limits")
  }
  interpret_unchecked(policy, packet)
}

// Strict decimal parser: no signs, whitespace, or leading zeroes.

///|
fn decimal(text : String, max : Int64) -> Int64 raise InputError {
  let chars = text.to_array()
  if chars.length() == 0 || (chars.length() > 1 && chars[0] == '0') {
    raise Invalid("invalid decimal: \{text}")
  }
  let mut value = 0L
  for ch in chars {
    if ch < '0' || ch > '9' {
      raise Invalid("invalid decimal: \{text}")
    }
    let digit = (ch.to_int() - 48).to_int64()
    // Check before multiplication, including for very long hostile input.
    if value > (max - digit) / 10L || digit > max {
      raise Invalid("decimal out of range: \{text}")
    }
    value = value * 10L + digit
  }
  value
}

///|
pub fn ipv4(text : String) -> Int64 raise InputError {
  let parts = text.split(".").to_array()
  if parts.length() != 4 {
    raise Invalid("expected four IPv4 octets: \{text}")
  }
  let mut value = 0L
  for part in parts {
    value = value * 256L + decimal(part.to_owned(), 255L)
  }
  value
}

///|
pub fn address(text : String) -> Span raise InputError {
  let parts = text.split("/").to_array()
  if parts.length() == 1 {
    let n = ipv4(text)
    return { lo: n, hi: n, }
  }
  if parts.length() != 2 {
    raise Invalid("invalid CIDR: \{text}")
  }
  let base = ipv4(parts[0].to_owned())
  let prefix = decimal(parts[1].to_owned(), 32L).to_int()
  let mut size = 1L
  for i = prefix; i < 32; i = i + 1 {
    size = size * 2L
  }
  if base % size != 0L {
    raise Invalid("CIDR has nonzero host bits: \{text}")
  }
  { lo: base, hi: base + size - 1L, }
}

///|
pub fn format_ipv4(n : Int64) -> String raise InputError {
  if n < 0L || n > 4294967295L {
    raise Invalid("invalid IPv4 number")
  }
  "\{n / 16777216L}.\{n / 65536L % 256L}.\{n / 256L % 256L}.\{n % 256L}"
}
