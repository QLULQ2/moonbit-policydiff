///|
fn explanation_packet_json(p : Packet) -> Json {
  {
    "src": @json.to_json(try! format_ipv4(p.src)),
    "dst": @json.to_json(try! format_ipv4(p.dst)),
    "sport": @json.to_json(p.sport.to_int()),
    "dport": @json.to_json(p.dport.to_int()),
    "protocol": @json.to_json(protocol_name(p.protocol)),
  }
}

///|
/// Versioned independently from comparison reports (report_version remains 1).
pub fn shadow_report_json(result : ShadowExplanation) -> Json {
  let blockers : Array[Json] = []
  for blocker in result.blockers {
    blockers.push({
      "rule_id": @json.to_json(blocker.rule_id),
      "position": @json.to_json(blocker.position),
      "action": @json.to_json(action_name(blocker.action)),
      "regions": @json.to_json(blocker.regions.map(region_json)),
      "witness": explanation_packet_json(blocker.witness),
    })
  }
  {
    "shadow_report_version": 1,
    "complete": @json.to_json(result.complete),
    "reason": if result.complete {
      @json.null
    } else {
      @json.to_json("analysis_budget_exhausted")
    },
    "domain": {
      "bounds": domain_json(result.domain),
      "protocols": ["tcp", "udp"],
    },
    "rule_id": @json.to_json(result.rule_id),
    "position": @json.to_json(result.position),
    "status": match result.status {
      None => @json.null
      Some(s) => @json.to_json(shadow_name(s))
    },
    "blockers": @json.to_json(blockers),
    "reachable": @json.to_json(result.reachable.map(region_json)),
    "reachable_witness": match result.reachable_witness {
      None => @json.null
      Some(p) => explanation_packet_json(p)
    },
    "stats": {
      "operations": @json.to_json(result.stats.operations),
      "peak_collection_boxes": @json.to_json(result.stats.peak_collection_boxes),
    },
  }
}

///|
pub fn shadow_report_text(result : ShadowExplanation) -> String {
  let lines = [
    "规则 \{result.position}（\{result.rule_id}）遮挡解释；分析完成：\{result.complete}",
  ]
  lines.push(
    "范围：\{Repr(result.domain)}；TCP/UDP，结论仅对此范围有效。",
  )
  if result.status is Some(status) {
    lines.push("状态：\{shadow_name(status)}")
    for blocker in result.blockers {
      lines.push(
        "前置规则 \{blocker.position}（\{blocker.rule_id}，\{action_name(blocker.action)}）实际截走 \{blocker.regions.length()} 个区域；见证：\{packet_label(blocker.witness)}",
      )
    }
    if result.reachable_witness is Some(packet) {
      lines.push("仍可到达本规则的见证：\{packet_label(packet)}")
    }
    lines.push(
      "列出的是实际首条命中的流量归属，不代表最小覆盖集，也不代表删除这些规则后行为安全。",
    )
  } else {
    lines.push("预算耗尽：未知，已丢弃未完成的解释。")
  }
  lines.join("\n")
}
