# One-time no-publication runtime acceptance

This marker triggers a single controlled production staging run; a push cannot publish DNS.

First run 51920907899: compiled pipeline and encrypted staging succeeded; 308/308 eligible pairs verified, no additions deferred. The status renderer rejected the additional push event. Fixed with an end-to-end regression test. Retry runs staging only, with the original daily audit mode.
