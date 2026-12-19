///|
fn object_fields(
  value : Json,
  names : Array[String],
  path : String,
) -> Map[String, Json] raise InputError {
  guard value is Object(fields) else {
    raise Invalid("\{path}: expected object")
  }
  for key, _ in fields {
    if !names.contains(key) {
      raise Invalid("\{path}.\{key}: unknown field")
    }
  }
  for name in names {
    if !fields.contains(name) {
      raise Invalid("\{path}.\{name}: required field missing")
    }
  }
  fields
}

///|
fn required(fields : Map[String, Json], key : String) -> Json {
  // Called only after object_fields checked every required key.
  match fields.get(key) {
    Some(value) => value
    None => panic()
  }
}

///|
fn string_value(value : Json, path : String) -> String raise InputError {
  match value {
    String(s) => s
    _ => raise Invalid("\{path}: expected string")
  }
}

///|
fn action_value(value : Json, path : String) -> Action raise InputError {
  match string_value(value, path) {
    "allow" => Allow
    "deny" => Deny
    _ => raise Invalid("\{path}: expected allow or deny")
  }
}

///|
fn port_value(value : Json, path : String) -> Int64 raise InputError {
  match value {
    Number(_, repr=Some(text)) =>
      decimal(text, 65535L) catch {
        Invalid(_) =>
          raise Invalid("\{path}: expected integer literal from 0 to 65535")
      }
    _ => raise Invalid("\{path}: expected numeric port")
  }
}

///|
fn port_span(value : Json, path : String) -> Span raise InputError {
  guard value is Array(values) && values.length() == 2 else {
    raise Invalid("\{path}: expected [lower, upper]")
  }
  let lo = port_value(values[0], "\{path}[0]")
  let hi = port_value(values[1], "\{path}[1]")
  if lo > hi {
    raise Invalid("\{path}: lower port exceeds upper port")
  }
  { lo, hi, }
}

///|
fn address_value(value : Json, path : String) -> Span raise InputError {
  let text = string_value(value, path)
  address(text) catch {
    Invalid(message) => raise Invalid("\{path}: \{message}")
  }
}

///|
/// Version 1: strict fields, duplicate-key rejection, explicit defaults.
pub fn parse_policy(text : String) -> Policy raise InputError {
  let value = @json.parse(
    text[:],
    reject_duplicate_keys=true,
    preserve_number_repr=true,
  ) catch {
    error => raise Invalid("invalid JSON: \{error}")
  }
  let fields = object_fields(value, ["version", "default", "rules"], "policy")
  match required(fields, "version") {
    Number(_, repr=Some("1")) => ()
    _ => raise Invalid("policy.version: only numeric version 1 is supported")
  }
  let default_action = action_value(
    required(fields, "default"),
    "policy.default",
  )
  let rules_json = required(fields, "rules")
  guard rules_json is Array(values) else {
    raise Invalid("policy.rules: expected array")
  }
  let rules : Array[Rule] = []
  for index, value in values {
    let path = "policy.rules[\{index}]"
    let f = object_fields(
      value,
      ["id", "src", "dst", "protocol", "sport", "dport", "action"],
      path,
    )
    let id = string_value(required(f, "id"), "\{path}.id")
    let src = address_value(required(f, "src"), "\{path}.src")
    let dst = address_value(required(f, "dst"), "\{path}.dst")
    let protocol = match
      string_value(required(f, "protocol"), "\{path}.protocol") {
      "tcp" => Only(Tcp)
      "udp" => Only(Udp)
      "any" => Both
      _ =>
        raise Invalid(
          "\{path}.protocol: expected tcp, udp or any (TCP/UDP only)",
        )
    }
    let sport = port_span(required(f, "sport"), "\{path}.sport")
    let dport = port_span(required(f, "dport"), "\{path}.dport")
    let action = action_value(required(f, "action"), "\{path}.action")
    rules.push({ id, src, dst, protocol, sport, dport, action, })
  }
  let policy : Policy = { rules, default_action, }
  validate_policy(policy)
  policy
}

///|
/// A concrete five-field packet; addresses must be individual IPv4 values.
pub fn parse_packet(text : String) -> Packet raise InputError {
  let value = @json.parse(
    text[:],
    reject_duplicate_keys=true,
    preserve_number_repr=true,
  ) catch {
    error => raise Invalid("invalid packet JSON: \{error}")
  }
  let f = object_fields(
    value,
    ["src", "dst", "protocol", "sport", "dport"],
    "packet",
  )
  let src = ipv4(string_value(required(f, "src"), "packet.src"))
  let dst = ipv4(string_value(required(f, "dst"), "packet.dst"))
  let protocol = match
    string_value(required(f, "protocol"), "packet.protocol") {
    "tcp" => Tcp
    "udp" => Udp
    _ => raise Invalid("packet.protocol: expected tcp or udp")
  }
  let sport = port_value(required(f, "sport"), "packet.sport")
  let dport = port_value(required(f, "dport"), "packet.dport")
  { src, dst, protocol, sport, dport, }
}

///|
/// Four explicit closed ranges; the protocol domain is always TCP and UDP.
pub fn parse_domain(text : String) -> Domain raise InputError {
  let value = @json.parse(
    text[:],
    reject_duplicate_keys=true,
    preserve_number_repr=true,
  ) catch {
    error => raise Invalid("invalid domain JSON: \{error}")
  }
  let f = object_fields(value, ["src", "dst", "sport", "dport"], "domain")
  {
    src: address_value(required(f, "src"), "domain.src"),
    dst: address_value(required(f, "dst"), "domain.dst"),
    sport: port_span(required(f, "sport"), "domain.sport"),
    dport: port_span(required(f, "dport"), "domain.dport"),
  }
}
