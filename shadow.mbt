///|
/// A predecessor that is the actual first match for a nonempty part of target.
#derive(Eq, Debug)
pub(all) struct RuleBlocker {
  rule_id : String
  position : Int32
  action : Action
  regions : Array[Region]
  witness : Packet
}

///|
/// Separate from compare so explanation work never consumes its budget.
#derive(Eq, Debug)
pub(all) struct ShadowExplanation {
  domain : Domain
  rule_id : String
  position : Int32
  complete : Bool
  status : Shadow?
  blockers : Array[RuleBlocker]
  reachable : Array[Region]
  reachable_witness : Packet?
  stats : Stats
}

///|
/// Partition one rule's matching set by actual predecessor first matches.
/// These are traffic owners, not a minimal covering set or deletion advice.
pub fn explain_rule(
  policy : Policy,
  rule_id : String,
  domain~ : Domain = full_domain(),
  max_operations~ : Int32 = 1000000,
  max_boxes~ : Int32 = 100000,
) -> ShadowExplanation raise InputError {
  validate_policy(policy)
  validate_domain(domain)
  if max_operations < 0 || max_boxes < 0 {
    raise Invalid("budgets must be nonnegative")
  }
  let mut target_index = -1
  for i, rule in policy.rules {
    if rule.id == rule_id {
      target_index = i
      break
    }
  }
  if target_index < 0 {
    raise Invalid("rule ID not found: \{rule_id}")
  }
  let target = policy.rules[target_index]
  let budget : Budget = {
    max_operations,
    max_boxes,
    operations: 0,
    peak_boxes: 0,
  }
  try {
    let matched : Array[Box] = []
    let bounds : Domain = {
      src: target.src,
      dst: target.dst,
      sport: target.sport,
      dport: target.dport,
    }
    for protocol in [Tcp, Udp] {
      if protocol_matches(target.protocol, protocol) {
        match
          intersection(
            box_of(domain, protocol),
            box_of(bounds, protocol),
            budget,
          ) {
          None => ()
          Some(hit) => append_box(matched, hit, budget)
        }
      }
    }
    let mut remaining = matched
    let blockers : Array[RuleBlocker] = []
    // Bound the accumulated blocked fragments as one collection as well.
    let blocked : Array[Box] = []
    for i = 0; i < target_index; i = i + 1 {
      if remaining.is_empty() {
        break
      }
      tick(budget)
      let predecessor = policy.rules[i]
      let cut_bounds : Domain = {
        src: predecessor.src,
        dst: predecessor.dst,
        sport: predecessor.sport,
        dport: predecessor.dport,
      }
      let owned : Array[Box] = []
      let next : Array[Box] = []
      for piece in remaining {
        if !protocol_matches(predecessor.protocol, piece.protocol) {
          append_box(next, piece, budget)
          continue
        }
        match intersection(piece, box_of(cut_bounds, piece.protocol), budget) {
          None => append_box(next, piece, budget)
          Some(hit) => {
            append_box(owned, hit, budget)
            append_box(blocked, hit, budget)
            for fragment in subtract_hit(piece, hit, budget) {
              append_box(next, fragment, budget)
            }
          }
        }
      }
      if !owned.is_empty() {
        let packet = choose(owned[0])
        guard! matches(target, packet)
        guard! interpret_unchecked(policy, packet).position == Some(i + 1)
        blockers.push({
          rule_id: predecessor.id,
          position: i + 1,
          action: predecessor.action,
          regions: owned.map(to_region),
          witness: packet,
        })
      }
      remaining = next
    }
    let status = if matched.is_empty() {
      OutsideDomain
    } else if remaining.is_empty() {
      Full
    } else if blockers.is_empty() {
      Unshadowed
    } else {
      Partial
    }
    let reachable_witness = if remaining.is_empty() {
      None
    } else {
      let packet = choose(remaining[0])
      guard! interpret_unchecked(policy, packet).position ==
        Some(target_index + 1)
      Some(packet)
    }
    {
      domain,
      rule_id,
      position: target_index + 1,
      complete: true,
      status: Some(status),
      blockers,
      reachable: remaining.map(to_region),
      reachable_witness,
      stats: {
        operations: budget.operations,
        peak_collection_boxes: budget.peak_boxes,
      },
    }
  } catch {
    Exhausted =>
      {
        domain,
        rule_id,
        position: target_index + 1,
        complete: false,
        status: None,
        blockers: [],
        reachable: [],
        reachable_witness: None,
        stats: {
          operations: budget.operations,
          peak_collection_boxes: budget.peak_boxes,
        },
      }
  }
}
