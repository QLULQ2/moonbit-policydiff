///|
fn domain_fixture() -> String {
  "{\"src\":\"192.168.1.128/25\",\"dst\":\"192.168.1.20\",\"sport\":[0,65535],\"dport\":[1883,1883]}"
}

///|
test "domain-scoped equivalence never implies global equivalence" {
  let (old, new) = example_policies()
  let domain = parse_domain(domain_fixture())
  assert_eq(analyze(old, new).verdict, Different)
  let scoped = analyze(old, new, domain~)
  assert_eq(scoped.verdict, Equivalent)
  assert_eq(scoped.complete, true)
  assert_eq(scoped.domain, domain)
  assert_eq(scoped.after_shadow, [OutsideDomain, Unshadowed])
  guard! report_json(scoped, old, new) is Object(report)
  guard! required(report, "domain") is Object(scope)
  guard! required(scope, "bounds") is Object(bounds)
  assert_eq(required(bounds, "src") == ["192.168.1.128", "192.168.1.255"], true)
  assert_eq(
    report_text(scoped, old, new).contains("仅对此范围有效"),
    true,
  )
  let affected : Domain = { ..domain, src: address("192.168.1.10"), }
  assert_eq(analyze(old, new, domain=affected).verdict, Different)
  assert_eq(analyze(old, new, domain~, max_operations=0).verdict, Unknown)
}

///|
test "domain JSON requires all dimensions and rejects unknown semantics" {
  let good = domain_fixture()
  for key in ["src", "dst", "sport", "dport"] {
    guard! @json.parse(good[:]) is Object(f)
    ignore(f.remove(key))
    assert_eq(
      try {
        ignore(parse_domain(Json::object(f).stringify()))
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
        ("protocol", "tcp"),
        ("src", "192.168.1.10/24"),
        ("dst", "::1"),
        ("sport", [65535, 0]),
        ("dport", [1883.5, 1884]),
        ("dport", [0, 65536]),
      ] : Array[(String, Json)]) {
    guard! @json.parse(good[:]) is Object(f)
    f[key] = value
    assert_eq(
      try {
        ignore(parse_domain(Json::object(f).stringify()))
        false
      } catch {
        Invalid(_) => true
      },
      true,
    )
  }
  let duplicate = "{\"src\":\"0.0.0.0/0\",\"src\":\"0.0.0.0/0\",\"dst\":\"0.0.0.0/0\",\"sport\":[0,65535],\"dport\":[0,65535]}"
  assert_eq(
    try {
      ignore(parse_domain(duplicate))
      false
    } catch {
      Invalid(_) => true
    },
    true,
  )
}

///|
test "CLI domain option accepts explicit files and rejects missing or duplicate values" {
  assert_eq(
    parse_command(["compare", "old", "new", "--domain", "scope.json", "--json"]),
    CompareInDomain("old", "new", "scope.json", true, 1000000, 100000),
  )
  for
    args in [
      ["compare", "old", "new", "--domain"],
      ["compare", "old", "new", "--domain", "--json"],
      ["compare", "old", "new", "--domain", "a", "--domain", "b"],
      ["trace", "p", "pkt", "--domain", "a"],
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
