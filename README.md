# Blissful Abodes — Cloud-Native Hotel Booking & Occupancy Application

A beginner-friendly, cloud-native hotel reservation and live occupancy platform built with **Python (Flask)**, **Amazon DynamoDB**, and **Amazon SNS**, designed for deployment on **Amazon EC2 (Amazon Linux 2023)** using an **IAM Instance Profile**, **Gunicorn**, and **systemd**.

---

## Project Summary

Traditional hotel reservation workflows often struggle with uncoordinated room availability, delayed guest confirmations, and decentralized or insecure staff role administration. **Blissful Abodes** solves these challenges by:

1. **Preventing Overbooking Atomically**: Uses Amazon DynamoDB `TransactWriteItems` across `BlissfulAbodes_Bookings` and `BlissfulAbodes_RoomNights` so each room-night `(room_id, stay_date)` can only be reserved once.
2. **Centralizing Role-Based Access Control (RBAC)**: Stores user accounts, password hashes, `role` (`guest`, `staff`, `admin`), and `is_active` flags in `BlissfulAbodes_Users`, verifying live role state on every request.
3. **Maintaining Live Occupancy Data**: Gives staff a live occupancy board (`Available`, `Occupied`, `Cleaning`, `Maintenance`) with transactional Check-In and Check-Out workflows.
4. **Automating Notifications via Amazon SNS**: Publishes guest booking confirmations/cancellations (with `recipient_email` `MessageAttributes` for per-subscriber `FilterPolicy` privacy) and staff occupancy alerts.

---

## Repository Structure

```text
BlissfulAbodes/
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── login.html
│   ├── register.html
│   ├── rooms.html
│   ├── book_room.html
│   ├── my_bookings.html
│   ├── staff_dashboard.html
│   ├── admin_dashboard.html
│   └── error.html
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
└── .env.example
```

---

## Prerequisites

- **AWS Account** (Default Region: `us-east-1`)
- **4 Amazon DynamoDB Tables** (On-Demand capacity, tagged `Project=BlissfulAbodes`):
  1. `BlissfulAbodes_Users` — Partition Key: `email` (`String`)
  2. `BlissfulAbodes_Rooms` — Partition Key: `room_id` (`String`)
  3. `BlissfulAbodes_Bookings` — Partition Key: `booking_id` (`String`) + GSIs:
     - `guest_email-index` (PK: `guest_email` [S], SK: `created_at` [S])
     - `room_id-index` (PK: `room_id` [S], SK: `check_in_date` [S])
  4. `BlissfulAbodes_RoomNights` — Partition Key: `room_id` (`String`), Sort Key: `stay_date` (`String`)
- **2 Amazon SNS Standard Topics**:
  - `BlissfulAbodes-Guest-Notifications`
  - `BlissfulAbodes-Staff-Alerts`
- **IAM Role & Instance Profile** attached to EC2 (`BlissfulAbodes-EC2-Role`) with least-privilege permissions for those 4 tables/indexes and 2 SNS topics.
- **Python 3.9+** on Amazon Linux 2023 (or local machine for testing).

---

## Environment Configuration

**Important:** Neither Flask nor Gunicorn automatically loads `.env.example`.

- **Local development:** Copy `.env.example` to `.env` (`app.py` calls `load_dotenv()`):
  ```bash
  cp .env.example .env
  ```
- **EC2 production (systemd):** Create `/etc/blissful-abodes.env` with `chmod 600` (owned by `ec2-user` or `root` with `EnvironmentFile=/etc/blissful-abodes.env` in the systemd unit).

Replace placeholders in `.env` / `/etc/blissful-abodes.env`:
- `FLASK_SECRET_KEY` (generate with `python3 -c "import secrets; print(secrets.token_hex(32))"`)
- `SNS_BOOKING_TOPIC_ARN`
- `SNS_STAFF_TOPIC_ARN`

---

## Setup & Initialization Commands

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

# Load environment variables when running Flask CLI on EC2
set -a; source /etc/blissful-abodes.env; set +a

# 1. Seed 8 synthetic hotel rooms into BlissfulAbodes_Rooms
flask --app app seed-rooms

# 2. Create the initial Admin user securely in BlissfulAbodes_Users
flask --app app init-admin
```

---

## Running & Deploying on EC2 (Gunicorn + systemd)

Test interactively with Gunicorn:

```bash
gunicorn -w 2 -b 0.0.0.0:5000 app:app
```

Create `/etc/systemd/system/blissful-abodes.service`:

```ini
[Unit]
Description=Blissful Abodes Flask Hotel Booking App
After=network.target

[Service]
User=ec2-user
Group=ec2-user
WorkingDirectory=/home/ec2-user/BlissfulAbodes
EnvironmentFile=/etc/blissful-abodes.env
ExecStart=/home/ec2-user/BlissfulAbodes/.venv/bin/gunicorn -w 2 -b 0.0.0.0:5000 app:app
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Enable, start, and inspect logs:

```bash
sudo systemctl daemon-reload
sudo systemctl enable blissful-abodes
sudo systemctl start blissful-abodes
sudo systemctl status blissful-abodes
sudo journalctl -u blissful-abodes -n 50 --no-pager
```

---

## Testing & Troubleshooting

- **Health check:** `curl http://127.0.0.1:5000/health`
- **`AccessDeniedException` on DynamoDB/SNS:** Verify the EC2 IAM Instance Profile is attached and the policy ARNs match your AWS Account ID, Region (`us-east-1`), and exact table/topic names.
- **`ResourceNotFoundException`:** Confirm all 4 DynamoDB tables and the 2 GSIs on `BlissfulAbodes_Bookings` exist in `AWS_REGION`.
- **SNS Emails Not Arriving:** Amazon SNS email subscriptions begin in `PendingConfirmation`. Recipients must click **Confirm subscription** in the AWS confirmation email within 48 hours. Additionally, guest subscriptions created via the app include a `FilterPolicy` (`{"recipient_email": ["<email>"]}`) so guests only receive their own notices.
- **Session Reset / CSRF Errors:** Ensure `FLASK_SECRET_KEY` is set identically across restarts and do not run multiple Gunicorn workers with an unset ephemeral secret key.
