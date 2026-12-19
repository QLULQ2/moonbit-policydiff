// Synthetic, deterministic workloads, not captured vendor configurations.

///|
fn point(n : Int64) -> @probe.Span {
  { lo: n, hi: n, }
}

///|
fn broad_rule(id : String, action : @probe.Action) -> @probe.Rule {
  let d = @probe.full_domain()
  {
    id,
    src: d.src,
    dst: d.dst,
    sport: d.sport,
    dport: d.dport,
    protocol: Both,
    action,
  }
}

///|
fn workload(
  family : String,
  count : Int32,
  changes : Int32,
) -> (@probe.Policy, @probe.Policy) raise {
  if count < 1 || count > 4096 || changes < 0 || changes > count {
    fail("count must be 1..4096 and changes must be 0..count")
  }
  let old : Array[@probe.Rule] = []
  let new : Array[@probe.Rule] = []
  let default_action : @probe.Action = if family == "stripes" {
    Allow
  } else {
    Deny
  }
  match family {
    "disjoint" =>
      // Distinct /32 sources, all accessing one server and one TCP port.
      for i = 0; i < count; i = i + 1 {
        let r : @probe.Rule = {
          ..broad_rule("r\{i}", Allow),
          src: point(167772160L + i.to_int64()),
          dst: point(3232235796L),
          dport: point(1883L),
          protocol: Only(Tcp),
        }
        old.push(r)
        new.push(if i < changes { { ..r, action: Deny, } } else { r })
      }
    "shadowed" => {
      if changes >= count {
        fail("shadowed changes must be less than count")
      }
      old.push(broad_rule("first", Allow))
      new.push(broad_rule("first", Allow))
      for i = 1; i < count; i = i + 1 {
        let r = broad_rule("r\{i}", Allow)
        old.push(r)
        new.push(if i <= changes { { ..r, action: Deny, } } else { r })
      }
    }
    "stripes" => {
      if count % 4 != 0 {
        fail("stripes count must be a positive multiple of 4")
      }
      // Cut interior strips on each of four axes. Remaining cells can grow
      // roughly as the product of the number of gaps along every axis.
      let per_axis = count / 4
      for axis = 0; axis < 4; axis = axis + 1 {
        for j = 0; j < per_axis; j = j + 1 {
          let index = axis * per_axis + j
          let base = broad_rule("r\{index}", Deny)
          let r = match axis {
            0 => { ..base, src: point(167772161L + 2L * j.to_int64()), }
            1 => { ..base, dst: point(3232235777L + 2L * j.to_int64()), }
            2 => { ..base, sport: point(1001L + 2L * j.to_int64()), }
            _ => { ..base, dport: point(2001L + 2L * j.to_int64()), }
          }
          old.push(r)
          new.push(if index < changes { { ..r, action: Allow, } } else { r })
        }
      }
    }
    _ => fail("unknown workload family")
  }
  ({ rules: old, default_action, }, { rules: new, default_action, })
}

///|
fn verify_result(
  family : String,
  changes : Int32,
  old : @probe.Policy,
  new : @probe.Policy,
  result : @probe.Analysis,
) -> Unit raise {
  if !result.complete {
    assert_eq(result.verdict, Unknown)
    assert_eq(result.blocked.length(), 0)
    assert_eq(result.opened.length(), 0)
    return
  }
  let different = changes > 0 && family != "shadowed"
  assert_eq(result.verdict, if different { Different } else { Equivalent })
  if family == "disjoint" {
    assert_eq(result.opened.length(), 0)
    assert_eq(result.blocked.length(), changes)
    assert_eq(
      result.before_shadow.filter(s => s == Unshadowed).length(),
      old.rules.length(),
    )
  } else if family == "shadowed" {
    assert_eq(result.before_shadow[0], Unshadowed)
    assert_eq(
      result.before_shadow.filter(s => s == Full).length(),
      old.rules.length() - 1,
    )
    assert_eq(result.after_shadow, result.before_shadow)
  } else {
    assert_eq(result.blocked.length(), 0)
    assert_eq(result.opened.is_empty(), !different)
  }
  for w in [result.blocked_witness, result.opened_witness] {
    if w is Some(w) {
      assert_eq(@probe.interpret(old, w.packet), w.before)
      assert_eq(@probe.interpret(new, w.packet), w.after)
      assert_not_eq(w.before.action, w.after.action)
    }
  }
}

///|
test "workload generators have known behavior at zero, one and multiple edits" {
  for family in ["disjoint", "shadowed", "stripes"] {
    for changes in [0, 1, 2] {
      let (old, new) = workload(family, 8, changes)
      assert_eq(old.rules.length(), 8)
      assert_eq(new.rules.length(), 8)
      let mut actual_changes = 0
      for i, r in old.rules {
        if r != new.rules[i] {
          actual_changes = actual_changes + 1
        }
      }
      assert_eq(actual_changes, changes)
      let result = @probe.analyze(old, new)
      assert_eq(result.complete, true)
      verify_result(family, changes, old, new, result)
    }
  }
}
