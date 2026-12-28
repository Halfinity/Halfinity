<p align="center">
  <img src="./assets/ofir-halfin.png" alt="Ofir Halfin - Security Operations Engineer, Detection Engineering" width="100%">
</p><h1 align="center">Google SecOps × YARA-L 2.0</h1><p align="center">
  <a href="https://docs.cloud.google.com/chronicle/docs"><img alt="Google SecOps" src="https://img.shields.io/badge/Google%20SecOps-C87A3B?style=for-the-badge&amp;logo=googlecloud&amp;logoColor=white"></a>
  <a href="https://docs.cloud.google.com/chronicle/docs/yara-l/getting-started"><img alt="YARA-L 2.0" src="https://img.shields.io/badge/YARA--L%202.0-C87A3B?style=for-the-badge"></a>
  <img alt="BindPlane" src="https://img.shields.io/badge/BindPlane-253948?style=for-the-badge">
  <img alt="Unified Data Model" src="https://img.shields.io/badge/UDM-253948?style=for-the-badge">
</p><p align="center">
  <b>From raw telemetry to actionable detections.</b>
</p><p align="center">
  <a href="https://www.linkedin.com/in/ofir-halfin-aa9499243"><img alt="LinkedIn" src="https://img.shields.io/badge/LinkedIn-253948?style=flat-square&amp;logo=linkedin&amp;logoColor=white"></a>
  <a href="https://github.com/Halfinity#js-contribution-activity"><img alt="GitHub Activity" src="https://img.shields.io/badge/Activity-253948?style=flat-square&amp;logo=github&amp;logoColor=white"></a>
</p>The detection engineering lifecycle
<p align="center">
  <img src="./assets/detection-flow.gif" alt="Conceptual telemetry, correlation and detection animation" width="100%">
</p>Ingest	Normalize	Detect	Validate
BindPlane	UDM	YARA-L 2.0	Rule testing
Log onboarding	Parser & field coverage	Event correlation	Positive/negative cases
Telemetry health	Event consistency	Single & multi-event rules	False-positive tuning
Google SecOps engineering
<table>
  <tr>
    <td width="50%" valign="top">
      <h3>YARA-L 2.0</h3>
      Behavioral detection logic, event correlation, time windows, detection outcomes and rule tuning.
    </td>
    <td width="50%" valign="top">
      <h3>Unified Data Model</h3>
      Field mapping, normalized telemetry, data quality and detection-ready events.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>Threat Hunting</h3>
      Hypothesis-led UDM searches, pivots across related events, and investigation of suspicious behavior.
    </td>
    <td width="50%" valign="top">
      <h3>Detection Coverage</h3>
      MITRE ATT&amp;CK mapping, rule validation and identification of telemetry or detection gaps.
    </td>
  </tr>
</table>YARA-L 2.0 - Detection pattern
An illustrative lab rule that identifies a burst of failed authentication events in a ten-minute window. Example only, not production detection logic.
rule lab_failed_login_burst {
  meta:
    description = "Repeated failed login events in a lab"
    severity = "Medium"

  events:
    $login.metadata.event_type = "USER_LOGIN"
    $login.security_result.action = "FAIL"
    $login.principal.user.userid = $account
    $account != ""

  match:
    $account over 10m

  condition:
    #login >= 8
}
Google SecOps YARA-L documentation · MITRE ATT&CK
<p align="center">
  <sub>TELEMETRY &nbsp;→&nbsp; NORMALIZATION &nbsp;→&nbsp; DETECTION &nbsp;→&nbsp; INVESTIGATION</sub>
</p>
