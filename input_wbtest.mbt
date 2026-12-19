///|
fn fixture_json() -> Json {
  {
    "version": 1,
    "default": "deny",
    "rules": [
      {
        "id": "mqtt",
        "src": "192.168.1.0/24",
        "dst": "192.168.1.20",
        "protocol": "tcp",
        "sport": [0, 65535],
        "dport": [1883, 1883],
        "action": "allow",
      },
    ],
  }
}

///|
fn with_top(key : String, value : Json) -> String {
  guard! fixture_json() is Object(fields)
  fields[key] = value
  Json::object(fields).stringify()
}

///|
fn with_rule(key : String, value : Json) -> String {
  guard! fixture_json() is Object(fields)
  guard! required(fields, "rules") is Array(values)
  guard! values[0] is Object(rule)
  rule[key] = value
  Json::object(fields).stringify()
}

///|
fn reject_policy(text : String) -> Unit raise {
  assert_eq(
    try {
      ignore(parse_policy(text))
      false
    } catch {
      Invalid(_) => true
    },
    true,
  )
}

///|
test "JSON input matches the in-memory semantics and preserves rule order" {
  let policy = parse_policy(fixture_json().stringify())
  assert_eq(policy.rules[0], example_rule("mqtt", "192.168.1.0/24", Allow))
  assert_eq(policy.default_action, Deny)
  let (old, _) = example_policies()
  assert_eq(analyze(policy, old).verdict, Equivalent)
  let both = parse_policy(with_rule("protocol", "any"))
  assert_eq(both.rules[0].protocol, Both)
  let udp = parse_policy(with_rule("protocol", "udp"))
  assert_eq(udp.rules[0].protocol, Only(Udp))
  let empty = parse_policy("{\"version\":1,\"default\":\"allow\",\"rules\":[]}")
  assert_eq(empty.default_action, Allow)
  assert_eq(empty.rules.length(), 0)
}

///|
test "JSON required and unknown fields at both object levels" {
  for key in ["version", "default", "rules"] {
    guard! fixture_json() is Object(fields)
    ignore(fields.remove(key))
    reject_policy(Json::object(fields).stringify())
  }
  for key in ["id", "src", "dst", "protocol", "sport", "dport", "action"] {
    guard! fixture_json() is Object(fields)
    guard! required(fields, "rules") is Array(values)
    guard! values[0] is Object(rule)
    ignore(rule.remove(key))
    reject_policy(Json::object(fields).stringify())
  }
  reject_policy(with_top("defaults", "allow"))
  reject_policy(with_rule("destination", "0.0.0.0/0"))
  reject_policy(with_rule("tcp_flags", "SYN"))
}

///|
test "JSON rejects duplicate keys including escaped names and nested fields" {
  for
    text in [
      "{\"version\":1,\"version\":1,\"default\":\"deny\",\"rules\":[]}", "{\"version\":1,\"default\":\"deny\",\"def\\u0061ult\":\"allow\",\"rules\":[]}",
      "{\"version\":1,\"default\":\"deny\",\"rules\":[{\"id\":\"a\",\"id\":\"b\"}]}",
    ] {
    reject_policy(text)
  }
}

///|
test "JSON rejects unsupported semantics, wrong types, malformed documents" {
  for
    text in [
      "", "[]", "null", "true", "{}", "{", "{} trailing", "{\"version\":NaN}",
    ] {
    reject_policy(text)
  }
  for value in ([@json.null, true, "1", 0, 2, 1.5] : Array[Json]) {
    reject_policy(with_top("version", value))
  }
  for value in ([@json.null, true, "permit", "ALLOW", 1] : Array[Json]) {
    reject_policy(with_top("default", value))
  }
  for value in ([@json.null, true, {}, "rules", [@json.null]] : Array[Json]) {
    reject_policy(with_top("rules", value))
  }
  for value in (["icmp", "TCP", "", @json.null, 6] : Array[Json]) {
    reject_policy(with_rule("protocol", value))
  }
  for key in ["src", "dst"] {
    for
      value in (
        ["::1", "192.168.1.10/24", "256.0.0.0", 42, @json.null] : Array[Json]) {
      reject_policy(with_rule(key, value))
    }
  }
  for value in (["permit", true, @json.null] : Array[Json]) {
    reject_policy(with_rule("action", value))
  }
  for value in (["", @json.null, 1] : Array[Json]) {
    reject_policy(with_rule("id", value))
  }
}

///|
test "JSON port arrays are strict integer literals without float rounding" {
  for key in ["sport", "dport"] {
    for
      value in (
        [
          @json.null,
          "1883",
          1883,
          [],
          [1],
          [1, 2, 3],
          [2, 1],
          [-1, 0],
          [0, 65536],
          [true, 4],
          [0.5, 4],
        ] : Array[Json]) {
      reject_policy(with_rule(key, value))
    }
  }
  for
    raw in [
      "-0", "1.0", "1e0", "1883.0000000000000000001", "99999999999999999999999999999",
    ] {
    let value = @json.parse("[\{raw},65535]"[:], preserve_number_repr=true)
    reject_policy(with_rule("sport", value))
  }
  let p = parse_policy(with_rule("dport", [0, 65535]))
  assert_eq(p.rules[0].dport, { lo: 0L, hi: 65535L, })
}

///|
test "JSON repeated rule IDs are rejected with field context" {
  guard! fixture_json() is Object(fields)
  guard! required(fields, "rules") is Array(values)
  values.push(values[0])
  reject_policy(Json::object(fields).stringify())
  let message = try {
    ignore(parse_policy(with_rule("dport", [3, 2])))
    ""
  } catch {
    Invalid(s) => s
  }
  assert_eq(message.has_prefix("policy.rules[0].dport:"), true)
}

///|
test "CLI parsing accepts commands, flags, spaces and bounded budgets" {
  assert_eq(parse_command([]), Help)
  assert_eq(parse_command(["--help"]), Help)
  assert_eq(
    parse_command(["validate", "path with space.json", "--json"]),
    Validate("path with space.json", true),
  )
  assert_eq(
    parse_command(["compare", "old.json", "new.json"]),
    Compare("old.json", "new.json", false, 1000000, 100000),
  )
  assert_eq(
    parse_command([
      "compare", "old", "new", "--max-boxes", "0", "--json", "--max-operations",
      "2147483647",
    ]),
    Compare("old", "new", true, 2147483647, 0),
  )
}

///|
test "CLI rejects missing paths, typos, duplicates, overflowing budgets" {
  for
    args in [
      ["diff"],
      ["compare"],
      ["compare", "old"],
      ["validate", "--json"],
      ["validate", "old", "extra"],
      ["compare", "old", "new", "--jsno"],
      ["validate", "old", "--max-boxes", "1"],
      ["compare", "old", "new", "--max-boxes"],
      ["compare", "old", "new", "--max-boxes", "-1"],
      ["compare", "old", "new", "--max-operations", "2147483648"],
      ["compare", "old", "new", "--max-boxes", "1.5"],
      ["compare", "old", "new", "--json", "--json"],
      ["compare", "old", "new", "--max-boxes", "1", "--max-boxes", "2"],
    ] {
    assert_eq(
      try {
        ignore(parse_command(args))
        false
      } catch {
        Invalid(_) => true
      },
      true,
    )
  }
}

///|
test "JSON reports include exact regions, witness traces, IDs and completion" {
  let (old, new) = example_policies()
  let result = analyze(old, new)
  let report = report_json(result, old, new)
  let reparsed = @json.parse(report.stringify()[:])
  assert_eq(report == reparsed, true)
  guard! report is Object(fields)
  assert_eq(required(fields, "verdict") == "different", true)
  assert_eq(required(fields, "complete") == true, true)
  guard! required(fields, "blocked") is Array(blocked)
  assert_eq(blocked.length(), 1)
  guard! blocked[0] is Object(region)
  guard! required(region, "bounds") is Object(bounds)
  assert_eq(required(bounds, "src") == ["192.168.1.0", "192.168.1.127"], true)
  assert_eq(required(bounds, "sport") == [0, 65535], true)
  assert_eq(required(bounds, "dport") == [1883, 1883], true)
  guard! required(fields, "blocked_witness") is Object(witness)
  guard! required(witness, "packet") is Object(packet)
  assert_eq(required(packet, "sport") == 0, true)
  assert_eq(required(packet, "dport") == 1883, true)
  guard! required(witness, "after") is Object(trace)
  assert_eq(required(trace, "rule_id") == "new-deny", true)
  assert_eq(required(trace, "position") == 1, true)
  let unknown = analyze(old, new, max_operations=0)
  guard! report_json(unknown, old, new) is Object(incomplete)
  assert_eq(required(incomplete, "verdict") == "unknown", true)
  assert_eq(required(incomplete, "complete") == false, true)
  assert_eq(required(incomplete, "reason") == "analysis_budget_exhausted", true)
  assert_eq(required(incomplete, "blocked_witness") == @json.null, true)
  assert_eq(analysis_exit_code(result), 1)
  assert_eq(analysis_exit_code(unknown), 3)
  assert_eq(analysis_exit_code(analyze(old, old)), 0)
  let allow : Policy = { rules: [], default_action: Allow, }
  let deny : Policy = { rules: [], default_action: Deny, }
  guard! report_json(analyze(allow, deny), allow, deny)
    is Object(default_report)
  guard! required(default_report, "blocked_witness") is Object(default_witness)
  guard! required(default_witness, "before") is Object(default_trace)
  assert_eq(required(default_trace, "rule_id") == @json.null, true)
  assert_eq(required(default_trace, "position") == @json.null, true)
}
