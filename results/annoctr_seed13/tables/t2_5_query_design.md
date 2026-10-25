**Query tasks, the identifiers each contains, and the quasi-identifiers (field@level) per sequence type.**

| Q | Task | Identifiers | High | Moderate | Low |
|---|---|---|---|---|---|
| 1 | attack behavior | host | - | - | - |
| 2 | indicator analysis | internal_ip | industry@0 | industry@1 | industry@1 |
| 3 | attack mapping | - | - | - | - |
| 4 | affected systems | relationship, host | region@0 | region@1 | - |
| 5 | timeline | incident_id | incident_time@0 | incident_time@3 | incident_time@3 |
| 6 | account activity | account | business_unit@0 | business_unit@1 | business_unit@2 |
| 7 | infra correlation | host, internal_ip | - | - | - |
| 8 | incident summary | incident_id | industry@0 | industry@1 | industry@1 |
| 9 | campaign comparison | - | size@0 | size@0 | - |
| 10 | final assessment | victim_org | industry@0, region@0, size@0, business_unit@0 | industry@1, region@1, size@0, business_unit@1 | industry@1, business_unit@2 |
