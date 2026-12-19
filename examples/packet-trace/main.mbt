// This is a policy-model lookup, not a network probe or live firewall change.

///|
fn main {
  let text =
    #|{"version":1,"default":"deny","rules":[
    #|  {"id":"allow-mqtt","src":"192.168.1.0/24","dst":"192.168.1.20",
    #|   "protocol":"tcp","sport":[0,65535],"dport":[1883,1883],"action":"allow"}
    #|]}
  let policy = try! @policy.parse_policy(text)
  let rows : Array[Json] = []
  for port in [1883L, 1884L] {
    let packet : @policy.Packet = {
      src: try! @policy.ipv4("192.168.1.10"),
      dst: try! @policy.ipv4("192.168.1.20"),
      sport: 50000L,
      dport: port,
      protocol: Tcp,
    }
    let trace = try! @policy.interpret(policy, packet)
    let action = match trace.action {
      Allow => "allow"
      Deny => "deny"
    }
    rows.push({
      "src": "192.168.1.10",
      "dst": "192.168.1.20",
      "sport": 50000,
      "dport": @json.to_json(port.to_int()),
      "protocol": "tcp",
      "action": @json.to_json(action),
      "rule_id": match trace.rule_id {
        None => @json.null
        Some(id) => @json.to_json(id)
      },
      "position": match trace.position {
        None => @json.null
        Some(i) => @json.to_json(i)
      },
    })
  }
  println(@json.to_json(rows).stringify(indent=2))
}
