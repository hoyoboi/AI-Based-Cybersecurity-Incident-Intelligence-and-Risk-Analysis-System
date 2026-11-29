def generate_recommendations(category, risk_level="MEDIUM"):
    common=["Preserve relevant logs and review the incident timeline.","Verify the activity with the system or account owner before taking action."]
    choices={
      "Credential Attack":["Review the source IP and authentication history.","Examine affected user accounts and check for successful logins after failures.","Consider restricting suspicious access and resetting credentials where evidence justifies it."],
      "Network Reconnaissance":["Review contacted ports and examine network logs.","Investigate the originating host and confirm whether scanning was authorized."],
      "Suspicious Web Activity":["Inspect relevant request paths and HTTP response patterns.","Review web server security logs and validate whether the requests reached sensitive resources."],
      "Unusual Traffic":["Compare traffic volume with the normal baseline for the affected service.","Review network flow records and investigate the source and destination systems."],
      "Other":["Review the alert evidence and related system logs to determine the activity's context.","Confirm whether the activity matches an approved change or test."],
    }
    result=choices.get(category,choices["Other"])+common
    if risk_level in ("HIGH","CRITICAL"): result.insert(0,"Prioritize analyst review and follow your organization's incident response process.")
    return result
