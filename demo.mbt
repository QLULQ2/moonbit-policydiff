///|
fn example_rule(
  id : String,
  source : String,
  action : Action,
) -> Rule raise InputError {
  {
    id,
    src: address(source),
    dst: address("192.168.1.20"),
    sport: { lo: 0L, hi: 65535L, },
    dport: { lo: 1883L, hi: 1883L, },
    protocol: Only(Tcp),
    action,
  }
}

///|
fn example_policies() -> (Policy, Policy) raise InputError {
  let before : Policy = {
    rules: [example_rule("old-allow", "192.168.1.0/24", Allow)],
    default_action: Deny,
  }
  let after : Policy = {
    rules: [
      example_rule("new-deny", "192.168.1.0/25", Deny),
      example_rule("new-allow", "192.168.1.0/24", Allow),
    ],
    default_action: Deny,
  }
  (before, after)
}

///|
fn action_label(action : Action) -> String {
  match action {
    Allow => "允许"
    Deny => "拒绝"
  }
}

///|
fn trace_label(trace : Trace) -> String {
  match (trace.rule_id, trace.position) {
    (Some(id), Some(pos)) =>
      "\{action_label(trace.action)}，命中第 \{pos} 条规则（\{id}）"
    _ => "\{action_label(trace.action)}，使用默认动作"
  }
}

///|
/// Built-in demonstration; policies are currently constructed in MoonBit.
pub fn demo() -> Unit raise InputError {
  let (before, after) = example_policies()
  let result = analyze(before, after)
  println("MoonBit 访问策略语义差异：最小技术验证")
  println(
    "范围：完整 IPv4、TCP/UDP、来源与目标端口；首条命中生效。",
  )
  println(
    "分析完成：\{result.complete}；结论：\{Repr(result.verdict)}",
  )
  println(
    "新增阻断区域数：\{result.blocked.length()}；新增放行区域数：\{result.opened.length()}",
  )
  for region in result.blocked {
    println(
      "新增阻断来源：\{format_ipv4(region.bounds.src.lo)} ～ \{format_ipv4(region.bounds.src.hi)}",
    )
    println(
      "目标：\{format_ipv4(region.bounds.dst.lo)}，目标端口：\{Repr(region.bounds.dport)}，协议：\{Repr(region.protocol)}",
    )
  }
  let packet : Packet = {
    src: ipv4("192.168.1.10"),
    dst: ipv4("192.168.1.20"),
    sport: 50000L,
    dport: 1883L,
    protocol: Tcp,
  }
  println("具体访问：192.168.1.10:50000 → 192.168.1.20:1883 / TCP")
  println("修改前：\{trace_label(interpret(before, packet))}")
  println("修改后：\{trace_label(interpret(after, packet))}")
  match result.blocked_witness {
    None => println("没有新增阻断反例。")
    Some(w) => {
      let p = w.packet
      println(
        "自动生成的反例：\{format_ipv4(p.src)}:\{p.sport} → \{format_ipv4(p.dst)}:\{p.dport} / \{Repr(p.protocol)}",
      )
      println(
        "反例复核：原来\{trace_label(w.before)}；现在\{trace_label(w.after)}",
      )
    }
  }
  println("修改后各规则遮挡状态：\{Repr(result.after_shadow)}")
  println("运算次数与最大单集合碎片数：\{Repr(result.stats)}")
  let reversed : Policy = {
    rules: [after.rules[1], after.rules[0]],
    default_action: Deny,
  }
  println(
    "交换新规则顺序后，与原策略比较：\{Repr(analyze(before, reversed).verdict)}",
  )
  let limited = analyze(before, after, max_operations=0)
  println(
    "预算为零：\{Repr(limited.verdict)}，完成：\{limited.complete}",
  )
  println(
    "注意：这是策略模型的判断，不代表实际网络一定连通。",
  )
}
