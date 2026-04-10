package dcs.authz

default allow = false
default degrade_to_features = false

allow if {
  input.action == "ReadTelemetry"
}

allow if {
  input.action == "ExportWindow"
  input.env.risk_score < 0.6
  input.subject.roles[_] == "engineer"
}

allow if {
  input.action == "ExportWindow"
  input.env.risk_score < 0.6
  input.subject.roles[_] == "admin"
}

degrade_to_features if {
  input.action == "ExportWindow"
  input.env.risk_score >= 0.6
  input.env.risk_score < 0.8
}

allow if {
  input.action == "WriteSamplingProfile"
  input.env.risk_score < 0.4
  input.subject.device_trust == "high"
  input.subject.roles[_] == "engineer"
}

allow if {
  input.action == "WriteSamplingProfile"
  input.env.risk_score < 0.4
  input.subject.device_trust == "high"
  input.subject.roles[_] == "admin"
}
