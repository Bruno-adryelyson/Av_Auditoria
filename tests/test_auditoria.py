import unittest
import pandas as pd

from src.data_loader import prepare_dataframe
from src.auditoria import classify_suspicious_routes, transaction_summary, data_quality_checks
from src.metricas import calculate_kpis


class LogLabTests(unittest.TestCase):
    def setUp(self):
        sample = pd.DataFrame([
            {
                "timestamp": "2026-12-07T10:00:00Z", "level": "WARN", "service": "waf-edge",
                "status": 403, "duration_ms": 10, "route": "/api/search?q=%27%20OR%201%3D1--",
                "event": "request_blocked", "order_id": None, "client_ip": "203.0.113.10",
                "trace_id": "trace-1", "span_id": "span-1", "country": "BR",
            },
            {
                "timestamp": "2026-12-07T10:00:01Z", "level": "INFO", "service": "checkout-service",
                "status": 201, "duration_ms": 80, "route": "/checkout", "event": "purchase_completed",
                "order_id": "ord-1", "client_ip": "203.0.113.11", "trace_id": "trace-2",
                "span_id": "span-2", "country": "BR",
            },
        ])
        self.df = prepare_dataframe(sample)

    def test_kpis(self):
        metrics = calculate_kpis(self.df)
        self.assertEqual(metrics["total_events"], 2)
        self.assertEqual(metrics["errors"], 0)
        self.assertEqual(metrics["services"], 2)

    def test_suspicious_route_detection(self):
        suspicious = classify_suspicious_routes(self.df)
        self.assertEqual(len(suspicious), 1)
        self.assertEqual(suspicious.iloc[0]["suspicion_type"], "Possível SQL Injection")

    def test_transaction_summary(self):
        orders, summary = transaction_summary(self.df)
        self.assertEqual(len(orders), 1)
        self.assertEqual(summary["completed"], 1)

    def test_data_quality(self):
        checks = data_quality_checks(self.df)
        self.assertFalse(checks.empty)


if __name__ == "__main__":
    unittest.main()
