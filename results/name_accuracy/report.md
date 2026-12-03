| Case type | Should | Cases | Right | Right entry |
|---|---|---|---|---|
| exact | match | 150 | 150 (100%) | 150 |
| variant | match | 150 | 150 (100%) | 150 |
| spelling | match | 150 | 150 (100%) | 145 |
| short_name | match | 150 | 150 (100%) | 150 |
| companies | not match | 101 | 99 (98%) | - |
| near_miss | not match | 150 | 150 (100%) | - |

Recall 100.0% of 600 listed names; false positives on 0.8% of 251 clean names.

Same cases, the rule used until 3 Dec (OFAC only, no spelling pass):

| Case type | Should | Cases | Right | Right entry |
|---|---|---|---|---|
| exact | match | 150 | 93 (62%) | 71 |
| variant | match | 150 | 85 (57%) | 67 |
| spelling | match | 150 | 18 (12%) | 9 |
| short_name | match | 150 | 131 (87%) | 92 |
| companies | not match | 101 | 97 (96%) | - |
| near_miss | not match | 150 | 150 (100%) | - |

Recall 54.5% of 600 listed names; false positives on 1.6% of 251 clean names.

Held-out set (new seed, companies not used while tuning):

| Case type | Should | Cases | Right | Right entry |
|---|---|---|---|---|
| exact | match | 150 | 150 (100%) | 150 |
| variant | match | 150 | 150 (100%) | 150 |
| spelling | match | 150 | 150 (100%) | 145 |
| short_name | match | 150 | 150 (100%) | 150 |
| companies | not match | 60 | 59 (98%) | - |
| near_miss | not match | 150 | 150 (100%) | - |

Recall 100.0% of 600 listed names; false positives on 0.5% of 210 clean names.
