///|
test "indexed subtraction agrees with linear subtraction on overlapping cuts" {
  let g : Generator = { state: 7301L, }
  let packets = tiny_packets()
  for case_id = 0; case_id < 96; case_id = case_id + 1 {
    let cuts : Array[Box] = []
    for i = 0; i < 8 + case_id % 9; i = i + 1 {
      cuts.push({
        axes: [g.span(), g.span(), g.span(), g.span()],
        protocol: if i % 3 == 0 {
          Udp
        } else {
          Tcp
        },
      })
    }
    let a = [box_of(tiny_domain(), Tcp), box_of(tiny_domain(), Udp)]
    let indexed = difference(a, cuts, test_budget())
    let linear = difference_linear(a, cuts, test_budget())
    for packet in packets {
      let mut fast_count = 0
      let mut slow_count = 0
      for box in indexed {
        if box_contains(box, packet) {
          fast_count = fast_count + 1
        }
      }
      for box in linear {
        if box_contains(box, packet) {
          slow_count = slow_count + 1
        }
      }
      let hit = cuts.any(box => box_contains(box, packet))
      assert_eq(fast_count, if hit { 0 } else { 1 })
      assert_eq(fast_count, slow_count)
    }
  }
}

///|
test "tree bounding boxes cannot subtract empty gaps or the wrong protocol" {
  let a = [box_of(full_domain(), Tcp), box_of(full_domain(), Udp)]
  let cuts : Array[Box] = []
  for i = 0; i < 8; i = i + 1 {
    let src : Span = { lo: 2L * i.to_int64(), hi: 2L * i.to_int64(), }
    cuts.push({
      ..box_of(full_domain(), Tcp),
      axes: [src, full_domain().dst, full_domain().sport, full_domain().dport],
    })
  }
  let result = difference(a, cuts, test_budget())
  for protocol in [Tcp, Udp] {
    for src in [0L, 1L, 14L, 15L, 4294967295L] {
      let p : Packet = {
        src,
        dst: 4294967295L,
        sport: 65535L,
        dport: 0L,
        protocol,
      }
      let count = result.filter(box => box_contains(box, p)).length()
      assert_eq(
        count,
        if protocol == Tcp && (src == 0L || src == 14L) {
          0
        } else {
          1
        },
      )
    }
  }
}

///|
test "exact cardinality detects one missing packet in the full 97-bit domain" {
  let d = full_domain()
  let matched = [box_of(d, Tcp), box_of(d, Udp)]
  assert_eq(cardinality(matched[0]), @bigint.BigInt::from_int(1) << 96)
  let point : Box = {
    axes: [
      { lo: 0L, hi: 0L, },
      { lo: 0L, hi: 0L, },
      { lo: 0L, hi: 0L, },
      { lo: 0L, hi: 0L, },
    ],
    protocol: Tcp,
  }
  let missing_one = difference(matched, [point], test_budget())
  assert_eq(same_cardinality(matched, matched, test_budget()), true)
  assert_eq(same_cardinality(matched, missing_one, test_budget()), false)
  let rules : Array[Rule] = [
    {
      id: "single",
      src: point.axes[0],
      dst: point.axes[1],
      sport: point.axes[2],
      dport: point.axes[3],
      protocol: Only(Tcp),
      action: Deny,
    },
    {
      id: "rest",
      src: d.src,
      dst: d.dst,
      sport: d.sport,
      dport: d.dport,
      protocol: Both,
      action: Allow,
    },
  ]
  let p : Policy = { rules, default_action: Deny, }
  let result = analyze(p, p)
  assert_eq(result.verdict, Equivalent)
  assert_eq(result.before_shadow, [Unshadowed, Partial])
}

///|
test "observer preserves results, reports monotonic work and always finishes on budget stop" {
  let (old, new) = example_policies()
  let complete = analyze(old, new)
  for limit in [0, 1, complete.stats.operations / 2, complete.stats.operations] {
    let phases : Array[AnalysisPhase] = []
    let work : Array[Int32] = []
    let observer = fn(phase, count) {
      phases.push(phase)
      work.push(count)
    }
    let observed = analyze(
      old,
      new,
      max_operations=limit,
      observer=Some(observer),
    )
    let plain = analyze(old, new, max_operations=limit)
    assert_eq(observed, plain)
    assert_eq(phases[0], Validation)
    assert_eq(phases[phases.length() - 1], Finished)
    assert_eq(work[work.length() - 1], observed.stats.operations)
    for i = 1; i < work.length(); i = i + 1 {
      assert_eq(work[i] >= work[i - 1], true)
    }
  }
}
