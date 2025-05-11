# Classifier Comparison Report

Generated on: 2025-05-11 17:10:12

## Summary

* Rule-Based Classifier Accuracy: 79.31%
* ML Baseline Classifier Accuracy: 96.55%

* Rule-Based Classification Time: 0.11 ms per log
* ML Baseline Classification Time: 0.39 ms per log

* Rule-Based False Positives: 0
* ML Baseline False Positives: 1

## Comparative Analysis

* ML Baseline is 17.24% more accurate than Rule-Based classifier
* ML Baseline is 3.40x slower than Rule-Based classifier

## Detailed Results

![Comparison Chart](comparison_chart_20250511_171010.png)

### Per-Attack Type Performance

| Attack Type | Rule-Based Accuracy | ML Baseline Accuracy |
|------------|---------------------|---------------------|
| SSH Brute Force | 100.00% | 100.00% |
| SQL Injection Attempt | 33.33% | 100.00% |
| Command Injection | 75.00% | 100.00% |
| Cross-Site Scripting (XSS) | 100.00% | 85.71% |
| Port Scanning | 100.00% | 100.00% |
| Malware Upload | 57.14% | 100.00% |

## Conclusion

The ML baseline classifier currently outperforms the rule-based classifier in terms of accuracy. However, the rule-based classifier is faster, which may be beneficial for real-time classification.

### Recommendations

* Consider using the ML classifier for improved accuracy and more efficient processing.
* Consider a hybrid approach where the ML model helps identify new attack patterns that can be formalized as rules.
* The ML model could be improved with more training data and feature engineering.
