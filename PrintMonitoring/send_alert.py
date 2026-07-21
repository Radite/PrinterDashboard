"""
Email alert sender for printer fleet monitoring.
Uses internal SMTP relay - no authentication required (IP allow-listed by IT).
"""
import smtplib
from email.mime.text import MIMEText

SMTP_RELAY_HOST = "172.24.104.170"
SMTP_RELAY_PORT = 25
FROM_ADDR = "jmeghoo@pelicanenergytci.com"  # confirm with IT this is valid/allowed
TO_ADDR = "jmeghoo@pelicanenergytci.com"


def send_alert(subject: str, body: str, to_addr: str = TO_ADDR) -> bool:
    """
    Send an alert email via the internal SMTP relay.
    Returns True on success, False on failure (logs the error instead of raising,
    so a mail failure never crashes the polling loop).
    """
    msg = MIMEText(body)
    msg["Subject"] = subject
    msg["From"] = FROM_ADDR
    msg["To"] = to_addr

    try:
        with smtplib.SMTP(SMTP_RELAY_HOST, SMTP_RELAY_PORT, timeout=10) as server:
            server.set_debuglevel(2)  # prints full raw SMTP conversation - remove once diagnosed
            server.send_message(msg)
        print(f"[ALERT SENT] {subject}")
        return True
    except Exception as e:
        print(f"[ALERT FAILED] Could not send '{subject}': {e}")
        return False


if __name__ == "__main__":
    # Quick standalone test - run this file directly to confirm relay works
    # before wiring it into the main monitoring script
    ok = send_alert(
        subject="TEST: Printer Fleet Monitor Alert",
        body="This is a test message from the printer fleet monitoring system. "
             "If you received this, the SMTP relay connection is working correctly."
    )
    print("Test result:", "SUCCESS" if ok else "FAILED - check relay IP/port/firewall")