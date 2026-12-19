///|
fn protocol_name(p : Protocol) -> String {
  match p {
    Tcp => "tcp"
    Udp => "udp"
  }
}

///|
fn action_name(a : Action) -> String {
  match a {
    Allow => "allow"
    Deny => "deny"
  }
}

///|
fn verdict_name(v : Verdict) -> String {
  match v {
    Equivalent => "equivalent"
    Different => "different"
    Unknown => "unknown"
  }
}

///|
fn shadow_name(s : Shadow) -> String {
  match s {
    Unshadowed => "unshadowed"
    Partial => "partial"
    Full => "full"
    OutsideDomain => "outside_domain"
  }
}

///|
fn ip_range(s : Span) -> Json {
  // Report only validated analysis values.
  @json.to_json([try! format_ipv4(s.lo), try! format_ipv4(s.hi)])
}

///|
fn domain_json(d : Domain) -> Json {
  {
    "src": ip_range(d.src),
    "dst": ip_range(d.dst),
    "sport": @json.to_json([d.sport.lo.to_int(), d.sport.hi.to_int()]),
    "dport": @json.to_json([d.dport.lo.to_int(), d.dport.hi.to_int()]),
  }
}

///|
fn region_json(r : Region) -> Json {
  {
    "bounds": domain_json(r.bounds),
    "protocol": @json.to_json(protocol_name(r.protocol)),
  }
}

///|
fn trace_json(t : Trace) -> Json {
  {
    "action": @json.to_json(action_name(t.action)),
    "rule_id": match t.rule_id {
      None => @json.null
      Some(id) => @json.to_json(id)
    },
    "position": match t.position {
      None => @json.null
      Some(pos) => @json.to_json(pos)
    },
  }
}

///|
/// A single-packet lookup does not make a full-domain equivalence claim.
pub fn packet_trace_json(
  policy : Policy,
  packet : Packet,
) -> Json raise InputError {
  let trace = interpret(policy, packet)
  {
    "trace_version": 1,
    "scope": "single_packet",
    "packet": {
      "src": @json.to_json(format_ipv4(packet.src)),
      "dst": @json.to_json(format_ipv4(packet.dst)),
      "sport": @json.to_json(packet.sport.to_int()),
      "dport": @json.to_json(packet.dport.to_int()),
      "protocol": @json.to_json(protocol_name(packet.protocol)),
    },
    "decision": trace_json(trace),
  }
}

///|
pub fn packet_trace_text(
  policy : Policy,
  packet : Packet,
) -> String raise InputError {
  let trace = interpret(policy, packet)
  "\{packet_label(packet)}\n\{trace_label(trace)}\n范围：仅此数据包的策略匹配结果，不代表实际连接状态。"
}

///|
fn counterexample_json(w : Counterexample?) -> Json {
  match w {
    None => @json.null
    Some(w) => {
      let p = w.packet
      {
        "packet": {
          "src": @json.to_json(try! format_ipv4(p.src)),
          "dst": @json.to_json(try! format_ipv4(p.dst)),
          "sport": @json.to_json(p.sport.to_int()),
          "dport": @json.to_json(p.dport.to_int()),
          "protocol": @json.to_json(protocol_name(p.protocol)),
        },
        "before": trace_json(w.before),
        "after": trace_json(w.after),
      }
    }
  }
}

///|
fn shadows_json(policy : Policy, shadows : Array[Shadow]) -> Json {
  let rows : Array[Json] = []
  for i, shadow in shadows {
    rows.push({
      "id": @json.to_json(policy.rules[i].id),
      "position": @json.to_json(i + 1),
      "status": @json.to_json(shadow_name(shadow)),
    })
  }
  @json.to_json(rows)
}

///|
/// Stable versioned report; regions are complete only when complete=true.
pub fn report_json(result : Analysis, old : Policy, new : Policy) -> Json {
  {
    "report_version": 1,
    "verdict": @json.to_json(verdict_name(result.verdict)),
    "complete": @json.to_json(result.complete),
    "reason": if result.complete {
      @json.null
    } else {
      @json.to_json("analysis_budget_exhausted")
    },
    "domain": {
      "bounds": domain_json(result.domain),
      "protocols": @json.to_json(["tcp", "udp"]),
    },
    "blocked": @json.to_json(result.blocked.map(region_json)),
    "opened": @json.to_json(result.opened.map(region_json)),
    "blocked_witness": counterexample_json(result.blocked_witness),
    "opened_witness": counterexample_json(result.opened_witness),
    "before_shadow": shadows_json(old, result.before_shadow),
    "after_shadow": shadows_json(new, result.after_shadow),
    "stats": {
      "operations": @json.to_json(result.stats.operations),
      "peak_collection_boxes": @json.to_json(result.stats.peak_collection_boxes),
    },
  }
}

///|
fn packet_label(p : Packet) -> String {
  "\{try! format_ipv4(p.src)}:\{p.sport} → \{try! format_ipv4(p.dst)}:\{p.dport} / \{protocol_name(p.protocol)}"
}

///|
pub fn report_text(result : Analysis, old : Policy, new : Policy) -> String {
  let lines : Array[String] = [
    "结论：\{verdict_name(result.verdict)}；分析完成：\{result.complete}",
    "范围：IPv4 全地址、TCP/UDP、来源与目标端口 0～65535（策略模型，不代表实际连通性）",
  ]
  if result.domain != full_domain() {
    lines[1] = "范围：自定义 domain（仅对此范围有效）：\{Repr(result.domain)}"
  }
  if !result.complete {
    lines.push(
      "预算耗尽；差异与遮挡结果未完成，空数组不能解释为没有差异。",
    )
  } else {
    lines.push(
      "新增阻断区域：\{result.blocked.length()}；新增放行区域：\{result.opened.length()}",
    )
    for
      (name, regions) in [
        ("新增阻断", result.blocked),
        ("新增放行", result.opened),
      ] {
      for r in regions {
        let d = r.bounds
        lines.push(
          "\{name}：\{try! format_ipv4(d.src.lo)}～\{try! format_ipv4(d.src.hi)}:\{d.sport.lo}～\{d.sport.hi} → \{try! format_ipv4(d.dst.lo)}～\{try! format_ipv4(d.dst.hi)}:\{d.dport.lo}～\{d.dport.hi} / \{protocol_name(r.protocol)}",
        )
      }
    }
    for
      (name, witness) in [
        ("新增阻断反例", result.blocked_witness),
        ("新增放行反例", result.opened_witness),
      ] {
      if witness is Some(w) {
        lines.push("\{name}：\{packet_label(w.packet)}")
        lines.push(
          "  修改前：\{trace_label(w.before)}；修改后：\{trace_label(w.after)}",
        )
      }
    }
    for
      (name, policy, shadows) in [
        ("修改前", old, result.before_shadow),
        ("修改后", new, result.after_shadow),
      ] {
      for i, shadow in shadows {
        lines.push(
          "\{name}规则 \{i + 1}（\{policy.rules[i].id}）：\{shadow_name(shadow)}",
        )
      }
    }
  }
  lines.push(
    "运算次数：\{result.stats.operations}；最大单集合碎片数：\{result.stats.peak_collection_boxes}",
  )
  lines.join("\n")
}
