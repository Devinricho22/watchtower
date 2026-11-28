# Watchtower digest

## 2026-11-28T15:44:14.077Z · 20-cold-room-sensors.csv · baseline

**20-cold-room-sensors.csv** — first sighting (baseline).

CR-01,2026-11-27T06:00:00Z,3.1,C,81, CR-01,2026-11-27T06:05:00Z,3.2,C,80, CR-02,2026-11-27T06:30:00Z,3.3,C,80,

_Firewall flags: marker_token_

_Data quality issues:_
- row 8: blank required first field
- timestamps are not in chronological order (time goes backwards)
- mixed units in one feed: C, F
- column 3: extreme outlier value 9999.0 (median 3.3)
- column 5: negative value(s) [-12.0] in a mostly-positive measure

