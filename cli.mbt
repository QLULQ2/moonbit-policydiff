///|
#derive(Eq, Debug)
pub(all) enum Command {
  Help
  Validate(String, Bool)
  Trace(String, String, Bool)
  Compare(String, String, Bool, Int32, Int32)
  CompareInDomain(String, String, String, Bool, Int32, Int32)
  Explain(String, String, Bool, Int32, Int32, String?)
}

///|
pub fn cli_usage() -> String {
  (
    #|用法：
    #|  policydiff validate POLICY.json [--json]
    #|  policydiff trace POLICY.json PACKET.json [--json]
    #|  policydiff shadow POLICY.json RULE_ID [--json] [--domain DOMAIN.json] [--max-operations N] [--max-boxes N]
    #|  policydiff compare BEFORE.json AFTER.json [--json] [--max-operations N] [--max-boxes N]
    #|    可选：--domain DOMAIN.json（结论仅对该范围有效，协议域仍为 TCP/UDP）
    #|退出码：0=有效/等价/查询成功，1=不等价，2=输入或运行错误，3=预算耗尽/未知。
  )
}

///|
/// argv excludes the executable name. Flags may follow the positional paths.
pub fn parse_command(argv : Array[String]) -> Command raise InputError {
  if argv.is_empty() || argv == ["--help"] || argv == ["-h"] {
    return Help
  }
  let command = argv[0]
  let paths = if command == "validate" {
    1
  } else if command == "compare" || command == "trace" || command == "shadow" {
    2
  } else {
    raise Invalid("unknown command: \{command}")
  }
  if argv.length() < paths + 1 {
    raise Invalid("missing policy file path")
  }
  for i = 1; i <= paths; i = i + 1 {
    // Rule IDs may start with '--'; flags follow both positional arguments.
    let is_rule_id = command == "shadow" && i == 2
    if argv[i] == "" || (!is_rule_id && argv[i].has_prefix("--")) {
      raise Invalid("expected policy file path")
    }
  }
  let mut json_output = false
  let mut operations = 1000000
  let mut boxes = 100000
  let mut domain_path : String? = None
  let seen : Map[String, Bool] = Map([])
  let mut i = paths + 1
  while i < argv.length() {
    let flag = argv[i]
    if seen.contains(flag) {
      raise Invalid("duplicate option: \{flag}")
    }
    seen[flag] = true
    if flag == "--json" {
      json_output = true
      i = i + 1
    } else if (command == "compare" || command == "shadow") &&
      flag == "--domain" {
      if i + 1 >= argv.length() ||
        argv[i + 1] == "" ||
        argv[i + 1].has_prefix("--") {
        raise Invalid("--domain: missing domain file path")
      }
      domain_path = Some(argv[i + 1])
      i = i + 2
    } else if (command == "compare" || command == "shadow") &&
      (flag == "--max-operations" || flag == "--max-boxes") {
      if i + 1 >= argv.length() {
        raise Invalid("\{flag}: missing number")
      }
      let value = decimal(argv[i + 1], 2147483647L).to_int()
      if flag == "--max-operations" {
        operations = value
      } else {
        boxes = value
      }
      i = i + 2
    } else {
      raise Invalid("unknown option: \{flag}")
    }
  }
  if command == "validate" {
    Validate(argv[1], json_output)
  } else if command == "trace" {
    Trace(argv[1], argv[2], json_output)
  } else if command == "shadow" {
    Explain(argv[1], argv[2], json_output, operations, boxes, domain_path)
  } else {
    match domain_path {
      None => Compare(argv[1], argv[2], json_output, operations, boxes)
      Some(path) =>
        CompareInDomain(argv[1], argv[2], path, json_output, operations, boxes)
    }
  }
}

///|
pub fn analysis_exit_code(result : Analysis) -> Int32 {
  match result.verdict {
    Equivalent => 0
    Different => 1
    Unknown => 3
  }
}
