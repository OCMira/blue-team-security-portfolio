import unittest

from hunt import database, run_hunts


class HuntTests(unittest.TestCase):
    def test_four_hypotheses_and_negative_hunt(self):
        result = run_hunts(database())
        self.assertTrue(result["passed"])
        self.assertEqual([row["row_count"] for row in result["results"]], [1, 1, 1, 0])
        self.assertEqual(result["results"][0]["evidence"], ["C-001", "C-002", "C-003"])
        self.assertEqual(result["results"][1]["evidence"], ["B02", "B03", "B04"])
        self.assertEqual(result["results"][2]["evidence"], ["A03", "S06"])

    def test_approved_cloud_change_breaks_hypothesis(self):
        connection = database()
        connection.execute("UPDATE case_cloud SET approved = 1 WHERE id = 'C-002'")
        result = run_hunts(connection)
        self.assertFalse(result["passed"])
        self.assertEqual(result["results"][0]["row_count"], 0)

    def test_negative_hunt_becomes_positive_with_long_names(self):
        connection = database()
        for number in range(5):
            connection.execute("INSERT INTO packet VALUES (?,?,?,?)", (str(100 + number), "0", "192.0.2.99", f"{number:02}{'a' * 50}.example.test"))
        result = run_hunts(connection)
        self.assertFalse(result["passed"])
        self.assertEqual(result["results"][3]["row_count"], 1)

    def test_identity_consent_outside_hour_does_not_match(self):
        connection = database()
        connection.execute("UPDATE identity SET time = '2026-12-15T11:30:00Z' WHERE id = 'A03'")
        result = run_hunts(connection)
        self.assertFalse(result["passed"])
        self.assertEqual(result["results"][2]["row_count"], 0)


if __name__ == "__main__":
    unittest.main()
