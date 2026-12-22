# DNS-AI Observatory

**Последний завершённый цикл DNS-AI.**

Дата измерения: 2026-12-22T19:10:30.344399+00:00

Домены: 213 · DNS-пары: 597.

Показатели относятся к последнему завершённому циклу. Неизмеренное не считается отказом.

## DNS-AI

![DNS-AI](monitoring/hero.svg)

## Сводка

![Сводка](monitoring/status.svg)

## Доступность

![Доступность](monitoring/coverage.svg)

## История

![История](monitoring/history.svg)

## Аудит IP

![Аудит IP](monitoring/registry.svg)

## Репутация

![Репутация](monitoring/reputation.svg)

## Жизненный цикл IP

| Метрика | Значение |
|---|---:|
| active | 10 |
| standby | 2 |
| candidate | 0 |
| pending_validation | 2 |
| quarantined | 0 |
| retired | 0 |

## Резерв

| Метрика | Значение |
|---|---:|
| total_waiting | 777 |
| quarantined | 0 |
| promoted | 0 |
| archived_candidates | 190 |

## Устойчивость

| Метрика | Значение |
|---|---:|
| published_pairs | 597 |
| sampled_pairs | 51 |
| tls_verified_pairs | 22 |
| unverified_pairs | 29 |
| suspected_pairs | 44 |

## Донор

| Метрика | Значение |
|---|---:|
| donor_unique_ips | 9 |
| published_unique_ips | 10 |
| new_unique_ips | 4 |
| donor_pairs | 209 |

## Бюджет проверок

| Метрика | Значение |
|---|---:|
| logical_checks | 66 |
| actual_requests | 51 |
| deferred_requests | 0 |
| cache_hits | 15 |
| max_requests | 80 |

## Целостность

| Метрика | Значение |
|---|---:|
| published_pairs | 597 |
| previous_pairs | 597 |
| retirements | 0 |
| additions | 0 |
| unexplained_removals | 0 |
| unverified_additions | 0 |
| duplicate_pairs | 0 |

## Региональные измерения

- russia: доверенный узел не подключён
- belarus: доверенный узел не подключён

[Метрики JSON](monitoring/latest.json) · [История JSON](monitoring/history.json)

## Ротация донора

| Показатель | Значение |
|---|---:|
| added_pairs | 503 |
| removed_pairs | 509 |
| unchanged_pairs | 414 |
| removed_still_active | 25 |
| removed_with_repeated_failures | 1 |
| events_dropped | 0 |
| observed_events | 2918 |
| candidate_transitions | 236 |

[Агрегированная ротация](monitoring/candidate-rotation.json)

## Списки DNS

- [AdGuard](lists/adguard.txt)
- [Hosts](lists/hosts)
