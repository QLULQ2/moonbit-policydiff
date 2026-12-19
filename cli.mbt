///|
#derive(Eq, Debug)
pub(all) enum Command {
  Help
  Validate(String, Bool)
  Trace(String, String, Bool)
  Compare(String, String, Bool, Int32, Int32)
}

///|
pub fn cli_usage() -> String {
  (
    #|用法：
    #|  policydiff validate POLICY.json [--json]
    #|  policydiff trace POLICY.json PACKET.json [--json]
    #|  policydiff compare BEFORE.json AFTER.json [--json] [--max-operations N] [--max-boxes N]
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
  } else if command == "compare" || command == "trace" {
    2
  } else {
    raise Invalid("unknown command: \{command}")
  }
  if argv.length() < paths + 1 {
    raise Invalid("missing policy file path")
  }
  for i = 1; i <= paths; i = i + 1 {
    if argv[i] == "" || argv[i].has_prefix("--") {
      raise Invalid("expected policy file path")
    }
  }
  let mut json_output = false
  let mut operations = 1000000
  let mut boxes = 100000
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
    } else if command == "compare" &&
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
  } else {
    Compare(argv[1], argv[2], json_output, operations, boxes)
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
