///|
test "packet JSON boundaries and rule versus default lookup" {
  let packet = parse_packet(
    "{\"src\":\"0.0.0.0\",\"dst\":\"255.255.255.255\",\"protocol\":\"udp\",\"sport\":0,\"dport\":65535}",
  )
  assert_eq(packet.src, 0L)
  assert_eq(packet.dst, 4294967295L)
  assert_eq(packet.dport, 65535L)
  let (old, new) = example_policies()
  let mqtt = parse_packet(
    "{\"src\":\"192.168.1.10\",\"dst\":\"192.168.1.20\",\"protocol\":\"tcp\",\"sport\":50000,\"dport\":1883}",
  )
  assert_eq(interpret(old, mqtt).action, Allow)
  assert_eq(interpret(new, mqtt).rule_id, Some("new-deny"))
  guard! packet_trace_json(old, packet) is Object(report)
  assert_eq(required(report, "scope") == "single_packet", true)
  guard! required(report, "decision") is Object(decision)
  assert_eq(required(decision, "action") == "deny", true)
  assert_eq(required(decision, "rule_id") == @json.null, true)
  guard! packet_trace_json(new, mqtt) is Object(hit)
  guard! required(hit, "decision") is Object(matched)
  assert_eq(required(matched, "position") == 1, true)
}

///|
test "packet JSON rejects unsupported fields, ranges and rounded numbers" {
  let good = "{\"src\":\"192.168.1.10\",\"dst\":\"192.168.1.20\",\"protocol\":\"tcp\",\"sport\":50000,\"dport\":1883}"
  for field in ["src", "dst", "protocol", "sport", "dport"] {
    guard! @json.parse(good[:]) is Object(f)
    ignore(f.remove(field))
    assert_eq(
      try {
        ignore(parse_packet(Json::object(f).stringify()))
        false
      } catch {
        Invalid(_) => true
      },
      true,
    )
  }
  for
    (key, value) in (
      [
        ("protocol", "any"),
        ("src", "192.168.1.0/24"),
        ("dport", [1883, 1883]),
        ("dport", -1),
        ("sport", 65536),
        ("flags", "SYN"),
      ] : Array[(String, Json)]) {
    guard! @json.parse(good[:]) is Object(f)
    f[key] = value
    assert_eq(
      try {
        ignore(parse_packet(Json::object(f).stringify()))
        false
      } catch {
        Invalid(_) => true
      },
      true,
    )
  }
  for port in ["-0", "1883.0", "1e3", "1883.00000000000001"] {
    let text = "{\"src\":\"0.0.0.0\",\"dst\":\"0.0.0.0\",\"protocol\":\"tcp\",\"sport\":0,\"dport\":\{port}}"
    assert_eq(
      try {
        ignore(parse_packet(text))
        false
      } catch {
        Invalid(_) => true
      },
      true,
    )
  }
  let repeated = "{\"src\":\"0.0.0.0\",\"src\":\"1.1.1.1\",\"dst\":\"0.0.0.0\",\"protocol\":\"tcp\",\"sport\":0,\"dport\":0}"
  assert_eq(
    try {
      ignore(parse_packet(repeated))
      false
    } catch {
      Invalid(_) => true
    },
    true,
  )
}

///|
test "trace command supports JSON but not analysis budgets" {
  assert_eq(
    parse_command(["trace", "policy.json", "packet.json", "--json"]),
    Trace("policy.json", "packet.json", true),
  )
  for
    args in [
      ["trace", "policy.json"],
      ["trace", "a", "b", "--max-boxes", "1"],
      ["trace", "a", "b", "--json", "--json"],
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
