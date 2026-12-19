///|
test "shadow explanations partition every matched packet by actual first rule" {
  let generator : Generator = { state: 8471L, }
  let packets = tiny_packets()
  for case_id = 0; case_id < 64; case_id = case_id + 1 {
    let policy = generator.policy()
    let normal = analyze(policy, policy, domain=tiny_domain())
    assert_eq(normal.complete, true)
    for index, rule in policy.rules {
      let result = explain_rule(policy, rule.id, domain=tiny_domain())
      assert_eq(result.complete, true)
      assert_eq(result.status, Some(normal.before_shadow[index]))
      assert_eq(result.position, index + 1)
      let found : Array[Int32] = []
      for blocker in result.blockers {
        assert_eq(blocker.position < index + 1, true)
        assert_eq(found.contains(blocker.position), false)
        found.push(blocker.position)
        assert_eq(blocker.rule_id, policy.rules[blocker.position - 1].id)
        assert_eq(blocker.action, policy.rules[blocker.position - 1].action)
        assert_eq(matches(rule, blocker.witness), true)
        assert_eq(
          interpret(policy, blocker.witness).position,
          Some(blocker.position),
        )
        assert_eq(count_regions(blocker.regions, blocker.witness), 1)
      }
      if result.reachable_witness is Some(packet) {
        assert_eq(matches(rule, packet), true)
        assert_eq(interpret(policy, packet).position, Some(index + 1))
      }
      for packet in packets {
        let trace = interpret_unchecked(policy, packet)
        let mut covered = count_regions(result.reachable, packet)
        let reachable = matches(rule, packet) &&
          trace.position == Some(index + 1)
        assert_eq(covered, if reachable { 1 } else { 0 })
        for blocker in result.blockers {
          let hits = count_regions(blocker.regions, packet)
          let expected = matches(rule, packet) &&
            trace.position == Some(blocker.position)
          assert_eq(hits, if expected { 1 } else { 0 })
          covered = covered + hits
        }
        assert_eq(covered, if matches(rule, packet) { 1 } else { 0 })
      }
    }
  }
}

///|
test "two predecessors jointly cover target while covered predecessors are excluded" {
  let policy : Policy = {
    rules: [
      example_rule("lower", "192.168.1.0/25", Allow),
      example_rule("hidden-lower", "192.168.1.0/25", Deny),
      example_rule("upper", "192.168.1.128/25", Deny),
      example_rule("target", "192.168.1.0/24", Allow),
    ],
    default_action: Allow,
  }
  let result = explain_rule(policy, "target")
  assert_eq(result.status, Some(Full))
  assert_eq(result.blockers.map(b => b.rule_id), ["lower", "upper"])
  assert_eq(result.blockers[0].action, Allow)
  assert_eq(result.blockers[1].action, Deny)
  assert_eq(result.reachable.length(), 0)
  assert_eq(result.reachable_witness, None)
  assert_eq(result.blockers[0].regions[0].bounds.src, address("192.168.1.0/25"))
  assert_eq(
    result.blockers[1].regions[0].bounds.src,
    address("192.168.1.128/25"),
  )
  guard! shadow_report_json(result) is Object(report)
  assert_eq(required(report, "status") == "full", true)
  assert_eq(required(report, "shadow_report_version") == 1, true)
}

///|
test "partial explanations preserve real reachable witness and restricted domain" {
  let (_, policy) = example_policies()
  let partial = explain_rule(policy, "new-allow")
  assert_eq(partial.status, Some(Partial))
  assert_eq(partial.blockers.map(b => b.rule_id), ["new-deny"])
  guard! partial.reachable_witness is Some(packet)
  assert_eq(interpret(policy, packet).rule_id, Some("new-allow"))
  let domain = parse_domain(domain_fixture())
  let scoped = explain_rule(policy, "new-allow", domain~)
  assert_eq(scoped.status, Some(Unshadowed))
  assert_eq(scoped.domain, domain)
  assert_eq(scoped.blockers.length(), 0)
  assert_eq(
    explain_rule(policy, "new-deny", domain~).status,
    Some(OutsideDomain),
  )
  assert_eq(explain_rule(policy, "new-deny").status, Some(Unshadowed))
}

///|
test "shadow budget interruption discards all partial explanation and keeps identity" {
  let (_, policy) = example_policies()
  let full = explain_rule(policy, "new-allow")
  for limit = 0; limit < full.stats.operations; limit = limit + 1 {
    let result = explain_rule(policy, "new-allow", max_operations=limit)
    assert_eq(result.complete, false)
    assert_eq(result.status, None)
    assert_eq(result.rule_id, "new-allow")
    assert_eq(result.position, 2)
    assert_eq(result.blockers.length(), 0)
    assert_eq(result.reachable.length(), 0)
    assert_eq(result.reachable_witness, None)
    assert_eq(result.stats.operations <= limit, true)
    guard! shadow_report_json(result) is Object(report)
    assert_eq(required(report, "status") == @json.null, true)
    assert_eq(required(report, "complete") == false, true)
  }
  assert_eq(
    explain_rule(policy, "new-allow", max_operations=full.stats.operations),
    full,
  )
  assert_eq(explain_rule(policy, "new-allow", max_boxes=0).complete, false)
  let d = tiny_domain()
  let middle : Span = { lo: 1L, hi: 2L, }
  let fragmented : Policy = {
    rules: [
      {
        id: "cut",
        src: middle,
        dst: middle,
        sport: middle,
        dport: middle,
        protocol: Only(Tcp),
        action: Deny,
      },
      {
        id: "target",
        src: d.src,
        dst: d.dst,
        sport: d.sport,
        dport: d.dport,
        protocol: Only(Tcp),
        action: Allow,
      },
    ],
    default_action: Deny,
  }
  let stopped = explain_rule(fragmented, "target", domain=d, max_boxes=1)
  assert_eq(stopped.complete, false)
  assert_eq(stopped.stats.operations > 1, true)
  assert_eq(stopped.stats.peak_collection_boxes, 1)
  assert_eq(stopped.blockers.length(), 0)
  assert_eq(stopped.reachable.length(), 0)
  assert_eq(
    try {
      ignore(explain_rule(policy, "missing"))
      false
    } catch {
      Invalid(_) => true
    },
    true,
  )
  assert_eq(
    try {
      ignore(explain_rule(policy, "new-allow", max_boxes=-1))
      false
    } catch {
      Invalid(_) => true
    },
    true,
  )
}

///|
test "shadow explanations separate protocol, ports and exact numeric edges" {
  let d = full_domain()
  let first : Rule = {
    id: "max",
    src: { lo: 4294967295L, hi: 4294967295L, },
    dst: d.dst,
    sport: { lo: 65535L, hi: 65535L, },
    dport: { lo: 0L, hi: 0L, },
    protocol: Only(Udp),
    action: Deny,
  }
  let target : Rule = {
    id: "all",
    src: d.src,
    dst: d.dst,
    sport: d.sport,
    dport: d.dport,
    protocol: Both,
    action: Deny,
  }
  let policy : Policy = { rules: [first, target], default_action: Deny, }
  let result = explain_rule(policy, "all")
  assert_eq(result.status, Some(Partial))
  assert_eq(result.blockers.length(), 1)
  let b = result.blockers[0]
  assert_eq(b.witness.src, 4294967295L)
  assert_eq(b.witness.sport, 65535L)
  assert_eq(b.witness.dport, 0L)
  assert_eq(b.witness.protocol, Udp)
  assert_eq(b.regions[0].bounds, {
    src: first.src,
    dst: first.dst,
    sport: first.sport,
    dport: first.dport,
  })
  // Same action still shadows; deleting it is a different question.
  assert_eq(b.action, target.action)
}

///|
test "shadow command supports scope and rejects missing or duplicate options" {
  assert_eq(
    parse_command(["shadow", "p.json", "--target"]),
    Explain("p.json", "--target", false, 1000000, 100000, None),
  )
  assert_eq(
    parse_command([
      "shadow", "p.json", "target", "--json", "--domain", "d.json", "--max-operations",
      "23",
    ]),
    Explain("p.json", "target", true, 23, 100000, Some("d.json")),
  )
  for
    args in [
      ["shadow", "p"],
      ["shadow", "p", "r", "--domain"],
      ["shadow", "p", "r", "--max-boxes", "-1"],
      ["shadow", "p", "r", "--json", "--json"],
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
