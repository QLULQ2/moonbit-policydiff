///|
#derive(Eq, Debug)
pub(all) enum Shadow {
  Unshadowed
  Partial
  Full
  OutsideDomain
}

///|
#derive(Eq, Debug)
pub(all) enum Verdict {
  Equivalent
  Different
  Unknown
}

///|
#derive(Eq, Debug)
pub(all) struct Counterexample {
  packet : Packet
  before : Trace
  after : Trace
}

///|
#derive(Eq, Debug)
pub(all) struct Stats {
  operations : Int32
  peak_collection_boxes : Int32
}

// Result regions are inclusive, disjoint within each direction, and restricted
// to the explicitly recorded domain. Both protocols are always in that domain.

///|
#derive(Eq, Debug)
pub(all) struct Region {
  bounds : Domain
  protocol : Protocol
}

///|
#derive(Eq, Debug)
pub(all) struct Analysis {
  domain : Domain
  verdict : Verdict
  complete : Bool
  blocked : Array[Region]
  opened : Array[Region]
  blocked_witness : Counterexample?
  opened_witness : Counterexample?
  before_shadow : Array[Shadow]
  after_shadow : Array[Shadow]
  stats : Stats
}

///|
priv struct Compiled {
  allowed : Array[Box]
  shadows : Array[Shadow]
}

///|
/// Optional diagnostic milestones; nested shadow phases return to compilation.
#derive(Eq, Debug)
pub(all) enum AnalysisPhase {
  Validation
  CompileBefore
  ShadowBefore
  CompileAfter
  ShadowAfter
  BlockedDifference
  OpenedDifference
  Result
  Finished
}

///|
fn observe_phase(
  observer : ((AnalysisPhase, Int32) -> Unit)?,
  phase : AnalysisPhase,
  operations : Int32,
) -> Unit {
  if observer is Some(notify) {
    notify(phase, operations)
  }
}

///|
fn compile_policy(
  policy : Policy,
  domain : Domain,
  budget : Budget,
  observer : ((AnalysisPhase, Int32) -> Unit)?,
  compile_phase : AnalysisPhase,
  shadow_phase : AnalysisPhase,
) -> Compiled raise Exhausted {
  let universe : Array[Box] = []
  append_box(universe, box_of(domain, Tcp), budget)
  append_box(universe, box_of(domain, Udp), budget)
  let mut remaining = universe
  let allowed : Array[Box] = []
  let shadows : Array[Shadow] = []
  for rule in policy.rules {
    tick(budget)
    let bounds : Domain = {
      src: rule.src,
      dst: rule.dst,
      sport: rule.sport,
      dport: rule.dport,
    }
    let matched : Array[Box] = []
    for u in universe {
      if protocol_matches(rule.protocol, u.protocol) {
        match intersection(u, box_of(bounds, u.protocol), budget) {
          None => ()
          Some(hit) => append_box(matched, hit, budget)
        }
      }
    }
    let effective : Array[Box] = []
    let next : Array[Box] = []
    for r in remaining {
      // The clipped rule has at most one box per protocol.
      let mut handled = false
      for m in matched {
        if r.protocol != m.protocol {
          continue
        }
        handled = true
        match intersection(r, m, budget) {
          None => append_box(next, r, budget)
          Some(hit) => {
            append_box(effective, hit, budget)
            for piece in subtract_hit(r, hit, budget) {
              append_box(next, piece, budget)
            }
          }
        }
      }
      if !handled {
        append_box(next, r, budget)
      }
    }
    observe_phase(observer, shadow_phase, budget.operations)
    let shadow = if matched.is_empty() {
      OutsideDomain
    } else if effective.is_empty() {
      Full
    } else if same_cardinality(matched, effective, budget) {
      Unshadowed
    } else {
      Partial
    }
    observe_phase(observer, compile_phase, budget.operations)
    shadows.push(shadow)
    if rule.action == Allow {
      for box in effective {
        append_box(allowed, box, budget)
      }
    }
    remaining = next
  }
  if policy.default_action == Allow {
    for box in remaining {
      append_box(allowed, box, budget)
    }
  }
  { allowed, shadows, }
}

///|
fn to_region(b : Box) -> Region {
  {
    bounds: {
      src: b.axes[0],
      dst: b.axes[1],
      sport: b.axes[2],
      dport: b.axes[3],
    },
    protocol: b.protocol,
  }
}

///|
fn witness(boxes : Array[Box], old : Policy, new : Policy) -> Counterexample? {
  if boxes.is_empty() {
    return None
  }
  let packet = choose(boxes[0])
  guard! box_contains(boxes[0], packet)
  let before = interpret_unchecked(old, packet)
  let after = interpret_unchecked(new, packet)
  // A disagreement here indicates an implementation bug, not user input error.
  guard! before.action != after.action
  Some({ packet, before, after, })
}

///|
/// max_boxes caps each intermediate box collection (not total live memory).
/// An interrupted computation discards partial sets and reports Unknown.
pub fn analyze(
  old : Policy,
  new : Policy,
  domain~ : Domain = full_domain(),
  max_operations~ : Int32 = 1000000,
  max_boxes~ : Int32 = 100000,
  observer~ : ((AnalysisPhase, Int32) -> Unit)? = None,
) -> Analysis raise InputError {
  observe_phase(observer, Validation, 0)
  validate_policy(old)
  validate_policy(new)
  validate_domain(domain)
  if max_operations < 0 || max_boxes < 0 {
    raise Invalid("budgets must be nonnegative")
  }
  let budget : Budget = {
    max_operations,
    max_boxes,
    operations: 0,
    peak_boxes: 0,
  }
  try {
    observe_phase(observer, CompileBefore, budget.operations)
    let a = compile_policy(
      old,
      domain,
      budget,
      observer,
      CompileBefore,
      ShadowBefore,
    )
    observe_phase(observer, CompileAfter, budget.operations)
    let b = compile_policy(
      new,
      domain,
      budget,
      observer,
      CompileAfter,
      ShadowAfter,
    )
    observe_phase(observer, BlockedDifference, budget.operations)
    let blocked = difference(a.allowed, b.allowed, budget)
    observe_phase(observer, OpenedDifference, budget.operations)
    let opened = difference(b.allowed, a.allowed, budget)
    observe_phase(observer, Result, budget.operations)
    let result : Analysis = {
      domain,
      verdict: if blocked.is_empty() && opened.is_empty() {
        Equivalent
      } else {
        Different
      },
      complete: true,
      blocked: blocked.map(to_region),
      opened: opened.map(to_region),
      blocked_witness: witness(blocked, old, new),
      opened_witness: witness(opened, old, new),
      before_shadow: a.shadows,
      after_shadow: b.shadows,
      stats: {
        operations: budget.operations,
        peak_collection_boxes: budget.peak_boxes,
      },
    }
    observe_phase(observer, Finished, budget.operations)
    result
  } catch {
    Exhausted => {
      let result : Analysis = {
        domain,
        verdict: Unknown,
        complete: false,
        blocked: [],
        opened: [],
        blocked_witness: None,
        opened_witness: None,
        before_shadow: [],
        after_shadow: [],
        stats: {
          operations: budget.operations,
          peak_collection_boxes: budget.peak_boxes,
        },
      }
      observe_phase(observer, Finished, budget.operations)
      result
    }
  }
}

///|
pub fn region_contains(region : Region, packet : Packet) -> Bool {
  region.protocol == packet.protocol &&
  in_span(packet.src, region.bounds.src) &&
  in_span(packet.dst, region.bounds.dst) &&
  in_span(packet.sport, region.bounds.sport) &&
  in_span(packet.dport, region.bounds.dport)
}
