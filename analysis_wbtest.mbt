///|
fn test_budget() -> Budget {
  { max_operations: 10000000, max_boxes: 100000, operations: 0, peak_boxes: 0, }
}

///|
fn tiny_domain() -> Domain {
  let s : Span = { lo: 0L, hi: 3L, }
  { src: s, dst: s, sport: s, dport: s, }
}

///|
fn tiny_packets() -> Array[Packet] {
  let packets : Array[Packet] = []
  for protocol in [Tcp, Udp] {
    for a = 0; a < 4; a = a + 1 {
      for b = 0; b < 4; b = b + 1 {
        for c = 0; c < 4; c = c + 1 {
          for d = 0; d < 4; d = d + 1 {
            packets.push({
              src: a.to_int64(),
              dst: b.to_int64(),
              sport: c.to_int64(),
              dport: d.to_int64(),
              protocol,
            })
          }
        }
      }
    }
  }
  packets
}

// A deterministic data generator, not a probabilistic equivalence test.
// Every generated policy pair is checked on its ENTIRE declared tiny domain.

///|
priv struct Generator {
  mut state : Int64
}

///|
fn Generator::next(g : Generator, bound : Int32) -> Int32 {
  g.state = (g.state * 25173L + 13849L) % 65521L
  (g.state % bound.to_int64()).to_int()
}

///|
fn Generator::span(g : Generator) -> Span {
  let a = g.next(4).to_int64()
  let b = g.next(4).to_int64()
  if a < b {
    { lo: a, hi: b, }
  } else {
    { lo: b, hi: a, }
  }
}

///|
fn Generator::policy(g : Generator) -> Policy {
  let rules : Array[Rule] = []
  let count = g.next(7)
  for i = 0; i < count; i = i + 1 {
    let protocol = match g.next(3) {
      0 => Only(Tcp)
      1 => Only(Udp)
      _ => Both
    }
    rules.push({
      id: "r\{i}",
      src: g.span(),
      dst: g.span(),
      sport: g.span(),
      dport: g.span(),
      protocol,
      action: if g.next(2) == 0 {
        Allow
      } else {
        Deny
      },
    })
  }
  { rules, default_action: if g.next(2) == 0 { Allow } else { Deny }, }
}

///|
fn count_regions(regions : Array[Region], p : Packet) -> Int32 {
  let mut count = 0
  for r in regions {
    if region_contains(r, p) {
      count = count + 1
    }
  }
  count
}

///|
fn check_witness(
  w : Counterexample?,
  old : Policy,
  new : Policy,
  action : Action,
) -> Unit raise {
  match w {
    None => ()
    Some(w) => {
      assert_eq(interpret(old, w.packet), w.before)
      assert_eq(interpret(new, w.packet), w.after)
      assert_eq(w.before.action, action)
      assert_not_eq(w.before.action, w.after.action)
    }
  }
}

///|
fn check_shadows(
  policy : Policy,
  shadows : Array[Shadow],
  packets : Array[Packet],
) -> Unit raise {
  assert_eq(shadows.length(), policy.rules.length())
  for i, rule in policy.rules {
    let mut matched = 0
    let mut reached = 0
    for packet in packets {
      if matches(rule, packet) {
        matched = matched + 1
      }
      if interpret_unchecked(policy, packet).position == Some(i + 1) {
        reached = reached + 1
      }
    }
    let expected = if matched == 0 {
      OutsideDomain
    } else if reached == 0 {
      Full
    } else if reached == matched {
      Unshadowed
    } else {
      Partial
    }
    assert_eq(shadows[i], expected)
  }
}

///|
test "exhaustive 512-packet oracle for 96 deterministic policy pairs" {
  let packets = tiny_packets()
  assert_eq(packets.length(), 512)
  let g : Generator = { state: 20261219L % 65521L, }
  for case_id = 0; case_id < 96; case_id = case_id + 1 {
    let old = g.policy()
    let new = g.policy()
    let result = analyze(old, new, domain=tiny_domain())
    assert_eq(result.complete, true)
    assert_eq(result.domain, tiny_domain())
    let mut blocked = 0
    let mut opened = 0
    for packet in packets {
      let a = interpret_unchecked(old, packet).action
      let b = interpret_unchecked(new, packet).action
      let expect_blocked = a == Allow && b == Deny
      let expect_opened = a == Deny && b == Allow
      // Equality with 0/1 also checks that regions do not overlap.
      assert_eq(
        count_regions(result.blocked, packet),
        if expect_blocked {
          1
        } else {
          0
        },
      )
      assert_eq(
        count_regions(result.opened, packet),
        if expect_opened {
          1
        } else {
          0
        },
      )
      if expect_blocked {
        blocked = blocked + 1
      }
      if expect_opened {
        opened = opened + 1
      }
    }
    assert_eq(
      result.verdict,
      if blocked + opened == 0 {
        Equivalent
      } else {
        Different
      },
    )
    assert_eq(result.blocked_witness is Some(_), blocked > 0)
    assert_eq(result.opened_witness is Some(_), opened > 0)
    check_witness(result.blocked_witness, old, new, Allow)
    check_witness(result.opened_witness, old, new, Deny)
    check_shadows(old, result.before_shadow, packets)
    check_shadows(new, result.after_shadow, packets)
  }
}

///|
test "box subtraction: all one-dimensional interval pairs on every axis" {
  for axis = 0; axis < 4; axis = axis + 1 {
    for lo_a = 0; lo_a < 4; lo_a = lo_a + 1 {
      for hi_a = lo_a; hi_a < 4; hi_a = hi_a + 1 {
        for lo_b = 0; lo_b < 4; lo_b = lo_b + 1 {
          for hi_b = lo_b; hi_b < 4; hi_b = hi_b + 1 {
            let a = box_of(tiny_domain(), Tcp)
            let b = box_of(tiny_domain(), Tcp)
            a.axes[axis] = { lo: lo_a.to_int64(), hi: hi_a.to_int64(), }
            b.axes[axis] = { lo: lo_b.to_int64(), hi: hi_b.to_int64(), }
            let pieces = subtract_box(a, b, test_budget())
            for packet in tiny_packets() {
              let expected = box_contains(a, packet) && !box_contains(b, packet)
              let mut count = 0
              for piece in pieces {
                if box_contains(piece, packet) {
                  count = count + 1
                }
              }
              assert_eq(count, if expected { 1 } else { 0 })
            }
          }
        }
      }
    }
  }
}

///|
test "box subtraction: 128 four-dimensional cuts and protocol separation" {
  let g : Generator = { state: 17L, }
  let packets = tiny_packets()
  for i = 0; i < 128; i = i + 1 {
    let a : Box = {
      axes: [g.span(), g.span(), g.span(), g.span()],
      protocol: Tcp,
    }
    let b : Box = {
      axes: [g.span(), g.span(), g.span(), g.span()],
      protocol: if i % 3 == 0 {
        Udp
      } else {
        Tcp
      },
    }
    let pieces = subtract_box(a, b, test_budget())
    for packet in packets {
      let mut count = 0
      for piece in pieces {
        if box_contains(piece, packet) {
          count = count + 1
        }
      }
      assert_eq(
        count,
        if box_contains(a, packet) && !box_contains(b, packet) {
          1
        } else {
          0
        },
      )
    }
  }
}

///|
test "A01 A03 A04: subnet change, trace, partial shadow, and order reversal" {
  let (old, new) = example_policies()
  assert_eq(analyze(old, old).verdict, Equivalent)
  let result = analyze(old, new)
  assert_eq(result.complete, true)
  assert_eq(result.verdict, Different)
  assert_eq(result.after_shadow, [Unshadowed, Partial])
  assert_eq(result.blocked.length(), 1)
  assert_eq(result.opened.length(), 0)
  let region = result.blocked[0]
  assert_eq(region.bounds.src, address("192.168.1.0/25"))
  assert_eq(region.bounds.dst, address("192.168.1.20"))
  assert_eq(region.bounds.sport, { lo: 0L, hi: 65535L, })
  assert_eq(region.bounds.dport, { lo: 1883L, hi: 1883L, })
  assert_eq(region.protocol, Tcp)
  let packet : Packet = {
    src: ipv4("192.168.1.10"),
    dst: ipv4("192.168.1.20"),
    sport: 50000L,
    dport: 1883L,
    protocol: Tcp,
  }
  assert_eq(interpret(old, packet), {
    action: Allow,
    rule_id: Some("old-allow"),
    position: Some(1),
  })
  assert_eq(interpret(new, packet), {
    action: Deny,
    rule_id: Some("new-deny"),
    position: Some(1),
  })
  let reversed : Policy = {
    rules: [new.rules[1], new.rules[0]],
    default_action: Deny,
  }
  let reordered = analyze(old, reversed)
  assert_eq(reordered.verdict, Equivalent)
  assert_eq(reordered.after_shadow, [Unshadowed, Full])
  check_witness(result.blocked_witness, old, new, Allow)
}

///|
test "A02 A08 A09: union coverage and different rule IDs" {
  let old : Policy = {
    rules: [example_rule("whole", "192.168.1.0/24", Allow)],
    default_action: Deny,
  }
  let new : Policy = {
    rules: [
      example_rule("lower", "192.168.1.0/25", Allow),
      example_rule("upper", "192.168.1.128/25", Allow),
      example_rule("covered-by-two", "192.168.1.0/24", Deny),
    ],
    default_action: Deny,
  }
  let result = analyze(old, new)
  assert_eq(result.verdict, Equivalent)
  assert_eq(result.after_shadow, [Unshadowed, Unshadowed, Full])
}

///|
test "A05: inclusive port range shrinks at the upper endpoint" {
  let base = example_rule("ports", "192.168.1.0/24", Allow)
  let wide : Rule = { ..base, dport: { lo: 1883L, hi: 1884L, }, }
  let old : Policy = { rules: [wide], default_action: Deny, }
  let new : Policy = { rules: [base], default_action: Deny, }
  let result = analyze(old, new)
  assert_eq(result.blocked.length(), 1)
  assert_eq(result.blocked[0].bounds.dport, { lo: 1884L, hi: 1884L, })
  assert_eq(result.opened.length(), 0)
}

///|
test "A06: TCP to UDP produces both directions and verified witnesses" {
  let base = example_rule("mqtt", "192.168.1.0/24", Allow)
  let old : Policy = { rules: [base], default_action: Deny, }
  let new : Policy = {
    rules: [{ ..base, protocol: Only(Udp), }],
    default_action: Deny,
  }
  let result = analyze(old, new)
  assert_eq(result.blocked.length(), 1)
  assert_eq(result.opened.length(), 1)
  assert_eq(result.blocked[0].protocol, Tcp)
  assert_eq(result.opened[0].protocol, Udp)
  check_witness(result.blocked_witness, old, new, Allow)
  check_witness(result.opened_witness, old, new, Deny)
}

///|
test "A07: empty policies and default allow coverage" {
  let old : Policy = { rules: [], default_action: Allow, }
  let new : Policy = { rules: [], default_action: Deny, }
  let result = analyze(old, new)
  assert_eq(result.blocked.length(), 2)
  assert_eq(result.opened.length(), 0)
  assert_eq(result.blocked[0].bounds, full_domain())
  match result.blocked_witness {
    None => fail("expected default-action witness")
    Some(w) => {
      assert_eq(w.before.rule_id, None)
      assert_eq(w.before.position, None)
      assert_eq(w.after.rule_id, None)
    }
  }
  let explicit : Policy = {
    rules: [
      {
        ..example_rule("unused", "0.0.0.0/0", Allow),
        id: "all",
        dst: full_domain().dst,
        dport: full_domain().dport,
        protocol: Both,
      },
    ],
    default_action: Deny,
  }
  assert_eq(analyze(old, explicit).verdict, Equivalent)
}

///|
test "A10: IPv4/CIDR boundaries, roundtrip, and full-width subtraction" {
  assert_eq(address("0.0.0.0/0"), full_domain().src)
  assert_eq(address("255.255.255.255/32"), { lo: 4294967295L, hi: 4294967295L, })
  assert_eq(address("192.168.1.0/24").hi, ipv4("192.168.1.255"))
  assert_eq(address("192.168.1.0/25").hi, ipv4("192.168.1.127"))
  assert_eq(address("192.168.1.128/25").hi, ipv4("192.168.1.255"))
  for n in [0L, 1L, 2147483648L, 4294967295L] {
    assert_eq(ipv4(format_ipv4(n)), n)
  }
  let all = box_of(full_domain(), Tcp)
  for n in [0L, 4294967295L] {
    let cut : Box = {
      axes: [{ lo: n, hi: n, }, all.axes[1], all.axes[2], all.axes[3]],
      protocol: Tcp,
    }
    let pieces = subtract_box(all, cut, test_budget())
    assert_eq(pieces.length(), 1)
    assert_eq(
      pieces[0].axes[0],
      if n == 0L {
        { lo: 1L, hi: 4294967295L, }
      } else {
        { lo: 0L, hi: 4294967294L, }
      },
    )
  }
  let p : Policy = { rules: [], default_action: Allow, }
  let q : Policy = { rules: [], default_action: Deny, }
  let r = analyze(p, q)
  for port in [0L, 65535L] {
    let packet : Packet = {
      src: 4294967295L,
      dst: 0L,
      sport: port,
      dport: port,
      protocol: Udp,
    }
    assert_eq(count_regions(r.blocked, packet), 1)
  }
}

///|
test "A11: strict address parser rejects malformed and overflowing input" {
  for
    text in [
      "", "1.2.3", "1.2.3.256", "01.2.3.4", "1.2.3.-1", " 1.2.3.4", "1.2.3.4.", "192.168.1.10/24",
      "1.2.3.4/33", "1.2.3.4/-1", "1.2.3.4/", "0.0.0.0/00", "0.0.0.0/999999999999999999999999999999999999",
      "999999999999999999999999.0.0.0",
    ] {
    let rejected = try {
      ignore(address(text))
      false
    } catch {
      Invalid(_) => true
    }
    assert_eq(rejected, true)
  }
}

///|
test "A11: invalid intervals, repeated IDs, and invalid packets are rejected" {
  let base = example_rule("r", "192.168.1.0/24", Allow)
  let empty : Policy = { rules: [], default_action: Deny, }
  for
    span in [{ lo: -1L, hi: 1L, }, { lo: 2L, hi: 1L, }, { lo: 0L, hi: 65536L, }] {
    let bad : Policy = {
      rules: [{ ..base, sport: span, }],
      default_action: Deny,
    }
    let rejected = try {
      ignore(analyze(bad, empty))
      false
    } catch {
      Invalid(_) => true
    }
    assert_eq(rejected, true)
  }
  let unnamed : Policy = { rules: [{ ..base, id: "", }], default_action: Deny, }
  assert_eq(
    try {
      ignore(analyze(unnamed, empty))
      false
    } catch {
      Invalid(_) => true
    },
    true,
  )
  let duplicate : Policy = { rules: [base, base], default_action: Deny, }
  assert_eq(
    try {
      ignore(analyze(duplicate, empty))
      false
    } catch {
      Invalid(_) => true
    },
    true,
  )
  let bad_packet : Packet = {
    src: 4294967296L,
    dst: 0L,
    sport: 0L,
    dport: 0L,
    protocol: Tcp,
  }
  assert_eq(
    try {
      ignore(interpret(empty, bad_packet))
      false
    } catch {
      Invalid(_) => true
    },
    true,
  )
}

///|
test "A12: operation and fragmentation budgets never imply equivalence" {
  let (old, new) = example_policies()
  let complete = analyze(old, new)
  for limit = 0; limit < complete.stats.operations; limit = limit + 1 {
    let result = analyze(old, new, max_operations=limit)
    assert_eq(result.verdict, Unknown)
    assert_eq(result.complete, false)
    assert_eq(result.blocked.length(), 0)
    assert_eq(result.blocked_witness, None)
    assert_eq(result.stats.operations <= limit, true)
  }
  assert_eq(
    analyze(old, new, max_operations=complete.stats.operations).verdict,
    Different,
  )
  for cap in [0, 1] {
    let result = analyze(old, old, max_boxes=cap)
    assert_eq(result.verdict, Unknown)
    assert_eq(result.complete, false)
  }
  assert_eq(
    try {
      ignore(analyze(old, new, max_operations=-1))
      false
    } catch {
      Invalid(_) => true
    },
    true,
  )
}

///|
test "restricted domains are explicit; absent matches are not called shadowed" {
  let (old, new) = example_policies()
  let result = analyze(old, new, domain=tiny_domain())
  assert_eq(result.verdict, Equivalent)
  assert_eq(result.domain, tiny_domain())
  assert_eq(result.after_shadow, [OutsideDomain, OutsideDomain])
  assert_eq(analyze(old, new).verdict, Different)
}

///|
test "A12: fragmentation stops after the initial universe has been allocated" {
  let d = tiny_domain()
  let old : Policy = { rules: [], default_action: Allow, }
  let middle : Span = { lo: 1L, hi: 2L, }
  let new : Policy = {
    rules: [
      {
        id: "interior",
        src: middle,
        dst: middle,
        sport: middle,
        dport: middle,
        protocol: Only(Tcp),
        action: Deny,
      },
    ],
    default_action: Allow,
  }
  let result = analyze(old, new, domain=d, max_boxes=2)
  assert_eq(result.verdict, Unknown)
  assert_eq(result.complete, false)
  assert_eq(result.stats.peak_collection_boxes, 2)
  assert_eq(result.stats.operations > 2, true)
  let full = analyze(old, new, domain=d)
  assert_eq(full.verdict, Different)
  assert_eq(full.blocked.length(), 1)
  assert_eq(full.blocked[0].bounds, {
    src: middle,
    dst: middle,
    sport: middle,
    dport: middle,
  })
  assert_eq(full.opened.length(), 0)
}

///|
test "invalid address intervals and invalid domains fail before budget handling" {
  let base = example_rule("r", "192.168.1.0/24", Allow)
  let empty : Policy = { rules: [], default_action: Deny, }
  for
    span in [
      { lo: -1L, hi: 0L, },
      { lo: 0L, hi: 4294967296L, },
      { lo: 5L, hi: 4L, },
    ] {
    let bad : Policy = {
      rules: [{ ..base, src: span, }],
      default_action: Deny,
    }
    assert_eq(
      try {
        ignore(analyze(bad, empty, max_operations=0))
        false
      } catch {
        Invalid(_) => true
      },
      true,
    )
  }
  let bad_domain : Domain = { ..tiny_domain(), dport: { lo: 0L, hi: 65536L, }, }
  assert_eq(
    try {
      ignore(analyze(empty, empty, domain=bad_domain))
      false
    } catch {
      Invalid(_) => true
    },
    true,
  )
}

///|
test "deny matching default is reachable, not necessarily shadowed" {
  let rule = example_rule("deny", "0.0.0.0/0", Deny)
  let a : Policy = { rules: [rule], default_action: Deny, }
  let b : Policy = { rules: [], default_action: Deny, }
  let result = analyze(a, b)
  assert_eq(result.verdict, Equivalent)
  assert_eq(result.before_shadow, [Unshadowed])
}
