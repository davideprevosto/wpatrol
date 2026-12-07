| configuration | cache | wall, median (min-max) | CPU user+sys, mean | peak RSS | runs | exit |
|---|---|---|---|---|---|---|
| 0-none | warm | 7.3 ms (5.8 ms-11.4 ms) | 6.7 ms | 18 MiB | 10 | 0 |
| a-malware | warm | 53.40 s (51.55 s-59.91 s) | 58.20 s | 38 MiB | 10 | 1 |
| b-core | warm | 7.01 s (6.91 s-12.66 s) | 8.64 s | 35 MiB | 10 | 1 |
| c-hot | warm | 74.37 s (71.65 s-89.79 s) | 83.00 s | 40 MiB | 10 | 1 |
| d-full | warm | 95.94 s (94.57 s-98.17 s) | 103.05 s | 60 MiB | 10 | 1 |
| 0-none | cold | 13.0 ms (9.9 ms-19.5 ms) | 13.6 ms | 17 MiB | 10 | 0 |
| a-malware | cold | 52.46 s (51.93 s-53.17 s) | 56.14 s | 36 MiB | 10 | 1 |
| b-core | cold | 7.91 s (7.70 s-9.30 s) | 9.25 s | 31 MiB | 10 | 1 |
| c-hot | cold | 88.44 s (87.11 s-90.19 s) | 94.47 s | 40 MiB | 10 | 1 |
| d-full | cold | 97.24 s (96.12 s-98.27 s) | 105.17 s | 56 MiB | 10 | 1 |

| configuration | findings | by check | errors (check: count) | exit |
|---|---|---|---|---|
| 0-none | 0 | - | - | 0 |
| a-malware | 10 | content-malware: 2, uploads-php: 8 | - | 1 |
| b-core | 5 | core-integrity: 5 | - | 1 |
| c-hot | 15 | content-malware: 2, core-integrity: 5, uploads-php: 8 | - | 1 |
| d-full | 167 | content-malware: 2, core-integrity: 5, hardening: 49, permissions: 102, plugin-integrity: 1, uploads-php: 8 | admin-users: 50, database: 50, db-health: 50 | 1 |
