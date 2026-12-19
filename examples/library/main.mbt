// Fixed inputs keep this example independent of filesystem and async APIs.

///|
fn mqtt_rule(
  id : String,
  source : String,
  action : @policy.Action,
) -> @policy.Rule raise @policy.InputError {
  {
    id,
    src: @policy.address(source),
    dst: @policy.address("192.168.1.20"),
    sport: { lo: 0L, hi: 65535L, },
    dport: { lo: 1883L, hi: 1883L, },
    protocol: Only(Tcp),
    action,
  }
}

///|
fn main {
  let before : @policy.Policy = {
    rules: [try! mqtt_rule("old-allow", "192.168.1.0/24", Allow)],
    default_action: Deny,
  }
  let after : @policy.Policy = {
    rules: [
      try! mqtt_rule("new-deny", "192.168.1.0/25", Deny),
      try! mqtt_rule("new-allow", "192.168.1.0/24", Allow),
    ],
    default_action: Deny,
  }
  let result = try! @policy.analyze(before, after)
  println(@policy.report_json(result, before, after).stringify(indent=2))
}
