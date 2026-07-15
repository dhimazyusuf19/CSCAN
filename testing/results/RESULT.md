# CSCAN User Pipeline Validation

## Environment

Ubuntu 24.04
Wazuh Agent 4.14.5

## Scanner Status

- Endpoint : PASS
- Source Code : PASS
- Traffic : PASS

## Detection Result

| Metric | Value |
|--------|------:|
| True Positive | 58 |
| False Negative | 0 |
| False Positive | 7 |
| Precision | 0.892 |
| Recall | 1.000 |
| F1-Score | 0.943 |

## Classification Accuracy

| Metric | Accuracy |
|--------|---------:|
| ST | 1.000 |
| QR | 1.000 |
| SEV | 1.000 |

## Generated Data

- Raw log lines: 85
- Unique CBOM components: 76

## Improvements

- Fixed endpoint permission issue.
- Added TypeScript ECDSA detection for prime256v1/secp256r1.
- Added missing cscan_classify.py.
- Updated Wazuh log path.
- Improved user pipeline execution.
