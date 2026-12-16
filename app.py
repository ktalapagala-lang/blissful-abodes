"""
Blissful Abodes — Cloud-Native Hotel Reservation & Occupancy Management System
=============================================================================
Single-file Flask application integrating Amazon DynamoDB (centralized RBAC,
live room occupancy, and transactional overbooking prevention) and Amazon SNS
(automated guest reservation notices and staff occupancy alerts).
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from functools import wraps
import json
import logging
import os
import re
import secrets
from typing import Dict, List, Optional, Tuple
import uuid

import boto3
from botocore.exceptions import BotoCoreError, ClientError
import click
from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

# Load environment variables from .env if present (useful for local testing;
# systemd EnvironmentFile loads /etc/blissful-abodes.env in EC2 production).
load_dotenv()

# ---------------------------------------------------------------------------
# Logging Configuration (never log passwords, tokens, or AWS credentials)
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("blissful_abodes")

# ---------------------------------------------------------------------------
# Flask Application & Configuration
# ---------------------------------------------------------------------------
app = Flask(__name__)

_raw_secret = os.environ.get("FLASK_SECRET_KEY", "").strip()
if not _raw_secret:
    # Ephemeral fallback only for first-boot dev safety; production must set FLASK_SECRET_KEY.
    _raw_secret = secrets.token_hex(32)
    logger.warning(
        "FLASK_SECRET_KEY is not set; using an ephemeral key. "
        "Sessions will reset on restart. Set FLASK_SECRET_KEY in your environment."
    )

app.config["SECRET_KEY"] = _raw_secret
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("SESSION_COOKIE_SECURE", "false").strip().lower() == "true"
)
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)

# AWS Configuration (IAM Instance Profile provides credentials on EC2; no keys hardcoded)
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1").strip() or "us-east-1"
DYNAMODB_ENDPOINT_URL = os.environ.get("DYNAMODB_ENDPOINT_URL", "").strip() or None
SNS_ENDPOINT_URL = os.environ.get("SNS_ENDPOINT_URL", "").strip() or None

USERS_TABLE_NAME = os.environ.get("DYNAMODB_USERS_TABLE", "BlissfulAbodes_Users").strip()
ROOMS_TABLE_NAME = os.environ.get("DYNAMODB_ROOMS_TABLE", "BlissfulAbodes_Rooms").strip()
BOOKINGS_TABLE_NAME = os.environ.get("DYNAMODB_BOOKINGS_TABLE", "BlissfulAbodes_Bookings").strip()
ROOM_NIGHTS_TABLE_NAME = os.environ.get(
    "DYNAMODB_ROOM_NIGHTS_TABLE", "BlissfulAbodes_RoomNights"
).strip()

SNS_BOOKING_TOPIC_ARN = os.environ.get("SNS_BOOKING_TOPIC_ARN", "").strip()
SNS_STAFF_TOPIC_ARN = os.environ.get("SNS_STAFF_TOPIC_ARN", "").strip()
HIGH_OCCUPANCY_THRESHOLD = int(os.environ.get("HIGH_OCCUPANCY_THRESHOLD", "80"))

# Domain Constants
VALID_ROLES = ("guest", "staff", "admin")
VALID_ROOM_TYPES = ("Standard", "Deluxe", "Suite", "Executive")
VALID_OCCUPANCY_STATUSES = ("Available", "Occupied", "Cleaning", "Maintenance")
VALID_BOOKING_STATUSES = ("Confirmed", "CheckedIn", "CheckedOut", "Cancelled")
MAX_BOOKING_NIGHTS = 30  # Keeps TransactWriteItems <= 32 ops (well under DynamoDB's 100-op limit)

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
ROOM_ID_REGEX = re.compile(r"^[A-Za-z0-9_-]{2,20}$")


# ---------------------------------------------------------------------------
# AWS SDK Clients (Lazy / Reusable per worker)
# ---------------------------------------------------------------------------
def get_dynamodb_resource():
    """Return a boto3 DynamoDB resource configured for the target AWS Region."""
    kwargs = {"region_name": AWS_REGION}
    if DYNAMODB_ENDPOINT_URL:
        kwargs["endpoint_url"] = DYNAMODB_ENDPOINT_URL
    return boto3.resource("dynamodb", **kwargs)


def get_dynamodb_client():
    """Return a low-level boto3 DynamoDB client for TransactWriteItems."""
    kwargs = {"region_name": AWS_REGION}
    if DYNAMODB_ENDPOINT_URL:
        kwargs["endpoint_url"] = DYNAMODB_ENDPOINT_URL
    return boto3.client("dynamodb", **kwargs)


def get_sns_client():
    """Return a boto3 SNS client configured for the target AWS Region."""
    kwargs = {"region_name": AWS_REGION}
    if SNS_ENDPOINT_URL:
        kwargs["endpoint_url"] = SNS_ENDPOINT_URL
    return boto3.client("sns", **kwargs)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def mask_arn(arn: str) -> str:
    """Return an account-safe display representation of an AWS ARN."""
    if not arn:
        return "Not configured"
    parts = arn.split(":")
    if len(parts) >= 6 and len(parts[4]) == 12:
        parts[4] = f"****{parts[4][-4:]}"
        return ":".join(parts)
    return arn


def decimal_to_float(value):
    """Safely convert DynamoDB Decimal values for display or JSON serialization."""
    if isinstance(value, Decimal):
        return float(value)
    return value


def format_currency(amount) -> str:
    """Format a numeric/Decimal amount as USD currency string."""
    try:
        return f"${Decimal(str(amount)):,.2f}"
    except (InvalidOperation, ValueError, TypeError):
        return "$0.00"


app.jinja_env.filters["currency"] = format_currency


# ---------------------------------------------------------------------------
# Validation & Date Helpers
# ---------------------------------------------------------------------------
def normalize_email(email: str) -> str:
    return (email or "").strip().lower()


def is_valid_email(email: str) -> bool:
    return bool(email and len(email) <= 120 and EMAIL_REGEX.match(email))


def parse_stay_dates(check_in_str: str, check_out_str: str, require_future: bool = True):
    """
    Validate check-in and check-out ISO dates (YYYY-MM-DD) and return
    (check_in_date, check_out_date, night_strings_list).
    """
    try:
        check_in = date.fromisoformat((check_in_str or "").strip())
        check_out = date.fromisoformat((check_out_str or "").strip())
    except ValueError as exc:
        raise ValueError("Please provide valid check-in and check-out dates (YYYY-MM-DD).") from exc

    today = date.today()
    if require_future and check_in < today:
        raise ValueError("Check-in date cannot be in the past.")
    if check_out <= check_in:
        raise ValueError("Check-out date must be at least one night after check-in.")

    nights = (check_out - check_in).days
    if nights > MAX_BOOKING_NIGHTS:
        raise ValueError(f"Reservations are limited to a maximum of {MAX_BOOKING_NIGHTS} nights.")

    night_dates = [
        (check_in + timedelta(days=offset)).isoformat() for offset in range(nights)
    ]
    return check_in, check_out, night_dates


def is_safe_redirect_url(target: str) -> bool:
    """Allow only relative internal redirect targets to prevent open redirects."""
    if not target:
        return False
    return target.startswith("/") and not target.startswith("//")


# ---------------------------------------------------------------------------
# DynamoDB Pagination & Data Access Helpers
# ---------------------------------------------------------------------------
def scan_table_all(table_name: str, filter_expression=None) -> list:
    """Scan an entire DynamoDB table with proper LastEvaluatedKey pagination."""
    table = get_dynamodb_resource().Table(table_name)
    items = []
    kwargs = {}
    if filter_expression is not None:
        kwargs["FilterExpression"] = filter_expression

    while True:
        response = table.scan(**kwargs)
        items.extend(response.get("Items", []))
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            break
        kwargs["ExclusiveStartKey"] = last_key
    return items


def query_gsi_all(table_name: str, index_name: str, key_condition_expr) -> list:
    """Query a DynamoDB GSI with proper LastEvaluatedKey pagination."""
    table = get_dynamodb_resource().Table(table_name)
    items = []
    kwargs = {
        "IndexName": index_name,
        "KeyConditionExpression": key_condition_expr,
    }
    while True:
        response = table.query(**kwargs)
        items.extend(response.get("Items", []))
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            break
        kwargs["ExclusiveStartKey"] = last_key
    return items


def get_user_by_email(email: str) -> Optional[dict]:
    """Fetch a user record from BlissfulAbodes_Users by normalized email."""
    clean_email = normalize_email(email)
    if not clean_email:
        return None
    table = get_dynamodb_resource().Table(USERS_TABLE_NAME)
    resp = table.get_item(Key={"email": clean_email}, ConsistentRead=True)
    return resp.get("Item")


def get_room_by_id(room_id: str) -> Optional[dict]:
    """Fetch a room record from BlissfulAbodes_Rooms."""
    table = get_dynamodb_resource().Table(ROOMS_TABLE_NAME)
    resp = table.get_item(Key={"room_id": room_id}, ConsistentRead=True)
    return resp.get("Item")


def get_booking_by_id(booking_id: str) -> Optional[dict]:
    """Fetch a booking record from BlissfulAbodes_Bookings."""
    table = get_dynamodb_resource().Table(BOOKINGS_TABLE_NAME)
    resp = table.get_item(Key={"booking_id": booking_id}, ConsistentRead=True)
    return resp.get("Item")


def check_room_available_for_dates(room_id: str, night_dates: List[str]) -> bool:
    """
    Check BlissfulAbodes_RoomNights using strongly consistent queries to see
    if all requested stay dates are free for the given room.
    """
    if not night_dates:
        return False
    table = get_dynamodb_resource().Table(ROOM_NIGHTS_TABLE_NAME)
    from boto3.dynamodb.conditions import Key

    resp = table.query(
        KeyConditionExpression=Key("room_id").eq(room_id)
        & Key("stay_date").between(night_dates[0], night_dates[-1]),
        ConsistentRead=True,
    )
    occupied_dates = {item["stay_date"] for item in resp.get("Items", [])}
    return not any(d in occupied_dates for d in night_dates)


def compute_occupancy_summary(rooms: List[dict]) -> dict:
    """Calculate live occupancy statistics from the current room list."""
    total = len(rooms)
    counts = {status: 0 for status in VALID_OCCUPANCY_STATUSES}
    for room in rooms:
        status = room.get("occupancy_status", "Available")
        counts[status] = counts.get(status, 0) + 1

    occupied = counts.get("Occupied", 0)
    occupancy_pct = round((occupied / total) * 100, 1) if total > 0 else 0.0
    return {
        "total_rooms": total,
        "available": counts.get("Available", 0),
        "occupied": occupied,
        "cleaning": counts.get("Cleaning", 0),
        "maintenance": counts.get("Maintenance", 0),
        "occupancy_pct": occupancy_pct,
    }


# ---------------------------------------------------------------------------
# Amazon SNS Integration Helpers
# ---------------------------------------------------------------------------
def publish_guest_notification(
    guest_email: str,
    event_type: str,
    subject: str,
    message_body: str,
) -> dict:
    """
    Publish a booking lifecycle message to the Guest SNS topic using
    MessageAttributes so per-subscriber FilterPolicies prevent cross-guest leaks.
    Returns a dict describing whether Amazon SNS accepted the publish call.
    """
    if not SNS_BOOKING_TOPIC_ARN:
        return {
            "accepted": False,
            "message_id": "",
            "status_text": "SNS_NOT_CONFIGURED (SNS_BOOKING_TOPIC_ARN is unset)",
        }

    try:
        sns = get_sns_client()
        response = sns.publish(
            TopicArn=SNS_BOOKING_TOPIC_ARN,
            Subject=subject[:100],
            Message=message_body,
            MessageAttributes={
                "recipient_email": {
                    "DataType": "String",
                    "StringValue": normalize_email(guest_email),
                },
                "event_type": {
                    "DataType": "String",
                    "StringValue": event_type,
                },
            },
        )
        msg_id = response.get("MessageId", "")
        logger.info("SNS guest event=%s accepted message_id=%s", event_type, msg_id)
        return {
            "accepted": True,
            "message_id": msg_id,
            "status_text": f"Accepted by Amazon SNS (MessageId: {msg_id})",
        }
    except (ClientError, BotoCoreError) as exc:
        logger.error("SNS guest publish failed for event=%s: %s", event_type, exc)
        return {
            "accepted": False,
            "message_id": "",
            "status_text": f"SNS_PUBLISH_FAILED ({type(exc).__name__})",
        }


def publish_staff_alert(event_type: str, subject: str, message_body: str) -> dict:
    """
    Publish operational & live occupancy alerts to the Staff SNS topic.
    Never include sensitive personal customer data (only booking ID and room).
    """
    if not SNS_STAFF_TOPIC_ARN:
        return {
            "accepted": False,
            "message_id": "",
            "status_text": "SNS_NOT_CONFIGURED (SNS_STAFF_TOPIC_ARN is unset)",
        }

    try:
        sns = get_sns_client()
        response = sns.publish(
            TopicArn=SNS_STAFF_TOPIC_ARN,
            Subject=subject[:100],
            Message=message_body,
            MessageAttributes={
                "event_type": {
                    "DataType": "String",
                    "StringValue": event_type,
                },
            },
        )
        msg_id = response.get("MessageId", "")
        logger.info("SNS staff alert=%s accepted message_id=%s", event_type, msg_id)
        return {
            "accepted": True,
            "message_id": msg_id,
            "status_text": f"Accepted by Amazon SNS (MessageId: {msg_id})",
        }
    except (ClientError, BotoCoreError) as exc:
        logger.error("SNS staff alert failed for event=%s: %s", event_type, exc)
        return {
            "accepted": False,
            "message_id": "",
            "status_text": f"SNS_PUBLISH_FAILED ({type(exc).__name__})",
        }


def subscribe_email_to_topic(
    topic_arn: str,
    email: str,
    filter_recipient: bool = True,
) -> Tuple[bool, str]:
    """
    Create an Amazon SNS email subscription (starts in PendingConfirmation until
    the recipient clicks the AWS confirmation link in their inbox).
    """
    if not topic_arn:
        return False, "SNS Topic ARN is not configured."

    clean_email = normalize_email(email)
    kwargs = {
        "TopicArn": topic_arn,
        "Protocol": "email",
        "Endpoint": clean_email,
    }
    if filter_recipient:
        kwargs["Attributes"] = {
            "FilterPolicy": json.dumps({"recipient_email": [clean_email]}),
            "FilterPolicyScope": "MessageAttributes",
        }

    try:
        sns = get_sns_client()
        resp = sns.subscribe(**kwargs)
        sub_arn = resp.get("SubscriptionArn", "pending confirmation")
        logger.info("Initiated SNS email subscription; status=%s", sub_arn)
        return True, (
            "Amazon SNS subscription request sent. Check your email inbox and click "
            "the AWS 'Confirm subscription' link (expires after 48 hours if unconfirmed)."
        )
    except (ClientError, BotoCoreError) as exc:
        logger.error("SNS subscribe failed: %s", exc)
        return False, f"Could not create SNS subscription: {exc}"


# ---------------------------------------------------------------------------
# CSRF Protection & Centralized DynamoDB RBAC Middleware
# ---------------------------------------------------------------------------
def generate_csrf_token() -> str:
    """Return or create the per-session CSRF token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = generate_csrf_token


@app.before_request
def security_before_request():
    """
    1. Enforce CSRF protection on all state-changing POST requests.
    2. Load the authenticated user's live role and active status directly from
       DynamoDB (centralized RBAC) so role revocations take effect immediately.
    """
    g.current_user = None

    if request.method == "POST":
        expected_token = session.get("_csrf_token", "")
        submitted_token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
        if not expected_token or not submitted_token or not secrets.compare_digest(
            expected_token, submitted_token
        ):
            logger.warning("CSRF validation failed on path=%s", request.path)
            abort(400, description="Security validation failed (invalid or missing CSRF token).")

    user_email = session.get("user_email")
    if user_email:
        try:
            user = get_user_by_email(user_email)
        except (ClientError, BotoCoreError) as exc:
            logger.error("DynamoDB RBAC lookup failed: %s", exc)
            # Clear stale session if backend verification fails securely
            session.clear()
            flash("Unable to verify your session with AWS DynamoDB. Please sign in again.", "error")
            return

        if not user or not user.get("is_active", False):
            session.clear()
            flash("Your account is inactive or no longer exists.", "error")
            return

        g.current_user = user


@app.context_processor
def inject_template_globals():
    """Provide common context variables to all templates."""
    return {
        "current_user": getattr(g, "current_user", None),
        "aws_region": AWS_REGION,
        "sns_booking_configured": bool(SNS_BOOKING_TOPIC_ARN),
        "sns_staff_configured": bool(SNS_STAFF_TOPIC_ARN),
        "current_year": datetime.now(timezone.utc).year,
    }


def login_required(view_func):
    """Require an authenticated, active user stored in DynamoDB."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if g.current_user is None:
            flash("Please sign in to access this page.", "warning")
            return redirect(url_for("login", next=request.path))
        return view_func(*args, **kwargs)

    return wrapped


def role_required(*allowed_roles):
    """Enforce centralized DynamoDB role-based authorization."""

    def decorator(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            if g.current_user is None:
                flash("Please sign in to continue.", "warning")
                return redirect(url_for("login", next=request.path))
            user_role = g.current_user.get("role", "guest")
            if user_role not in allowed_roles:
                logger.warning(
                    "Unauthorized access attempt to %s by role=%s",
                    request.path,
                    user_role,
                )
                abort(403, description="You do not have permission to perform this action.")
            return view_func(*args, **kwargs)

        return wrapped

    return decorator


# ---------------------------------------------------------------------------
# Public & Guest Routes
# ---------------------------------------------------------------------------
@app.route("/health", methods=["GET"])
def health_check():
    """Lightweight health check endpoint for monitoring."""
    return jsonify(
        {
            "status": "ok",
            "service": "BlissfulAbodes",
            "aws_region": AWS_REGION,
            "sns_booking_configured": bool(SNS_BOOKING_TOPIC_ARN),
            "sns_staff_configured": bool(SNS_STAFF_TOPIC_ARN),
        }
    )


@app.route("/", methods=["GET"])
def index():
    """Home page showing live occupancy overview and featured rooms."""
    rooms = []
    summary = compute_occupancy_summary([])
    aws_error = None

    try:
        rooms = scan_table_all(ROOMS_TABLE_NAME)
        rooms.sort(key=lambda r: str(r.get("room_number", r.get("room_id", ""))))
        summary = compute_occupancy_summary(rooms)
    except (ClientError, BotoCoreError) as exc:
        logger.error("Failed to load rooms on index: %s", exc)
        aws_error = (
            "Could not connect to Amazon DynamoDB. Verify table names, AWS Region, "
            "and EC2 IAM Instance Profile permissions."
        )

    default_check_in = (date.today() + timedelta(days=1)).isoformat()
    default_check_out = (date.today() + timedelta(days=3)).isoformat()
    return render_template(
        "index.html",
        rooms=rooms[:6],
        summary=summary,
        aws_error=aws_error,
        default_check_in=default_check_in,
        default_check_out=default_check_out,
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    """Guest registration stored in BlissfulAbodes_Users with conditional write."""
    if g.current_user:
        return redirect(url_for("rooms_catalog"))

    if request.method == "POST":
        full_name = (request.form.get("full_name") or "").strip()
        email = normalize_email(request.form.get("email"))
        phone = (request.form.get("phone") or "").strip()
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""
        subscribe_sns = request.form.get("subscribe_sns") == "on"

        if len(full_name) < 2 or len(full_name) > 80:
            flash("Full name must be between 2 and 80 characters.", "error")
            return render_template("register.html", form_data=request.form)
        if not is_valid_email(email):
            flash("Please enter a valid email address.", "error")
            return render_template("register.html", form_data=request.form)
        if len(password) < 8:
            flash("Password must be at least 8 characters long.", "error")
            return render_template("register.html", form_data=request.form)
        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("register.html", form_data=request.form)

        now = utc_now_iso()
        user_item = {
            "email": email,
            "user_id": str(uuid.uuid4()),
            "full_name": full_name,
            "phone": phone[:25],
            "password_hash": generate_password_hash(password),
            # Security rule: self-registration ALWAYS assigns the 'guest' role.
            "role": "guest",
            "is_active": True,
            "sns_subscribed": subscribe_sns,
            "created_at": now,
            "updated_at": now,
            "updated_by": "self-registration",
        }

        try:
            table = get_dynamodb_resource().Table(USERS_TABLE_NAME)
            table.put_item(
                Item=user_item,
                ConditionExpression="attribute_not_exists(email)",
            )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code == "ConditionalCheckFailedException":
                flash("An account with this email already exists. Please sign in.", "error")
            else:
                logger.error("DynamoDB error during registration: %s", exc)
                flash("Registration failed due to a database error. Check AWS setup.", "error")
            return render_template("register.html", form_data=request.form)
        except BotoCoreError as exc:
            logger.error("AWS SDK error during registration: %s", exc)
            flash("Unable to reach Amazon DynamoDB. Check AWS credentials and network.", "error")
            return render_template("register.html", form_data=request.form)

        if subscribe_sns and SNS_BOOKING_TOPIC_ARN:
            ok, msg = subscribe_email_to_topic(
                SNS_BOOKING_TOPIC_ARN, email, filter_recipient=True
            )
            flash(msg, "info" if ok else "warning")

        flash("Account created successfully! Please sign in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html", form_data={})


@app.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate user against DynamoDB and start a hardened session."""
    if g.current_user:
        return redirect(url_for("post_login_redirect"))

    next_url = request.args.get("next", "")
    if request.method == "POST":
        email = normalize_email(request.form.get("email"))
        password = request.form.get("password") or ""
        next_url = request.form.get("next", "")

        if not is_valid_email(email) or not password:
            flash("Please enter both a valid email address and password.", "error")
            return render_template("login.html", next_url=next_url, email=email)

        try:
            user = get_user_by_email(email)
        except (ClientError, BotoCoreError) as exc:
            logger.error("DynamoDB error during login: %s", exc)
            flash("Unable to verify credentials with Amazon DynamoDB.", "error")
            return render_template("login.html", next_url=next_url, email=email)

        if not user or not check_password_hash(user.get("password_hash", ""), password):
            flash("Invalid email or password.", "error")
            return render_template("login.html", next_url=next_url, email=email)

        if not user.get("is_active", False):
            flash("This account has been suspended by an administrator.", "error")
            return render_template("login.html", next_url=next_url, email=email)

        # Prevent session fixation by clearing old session data before setting user identity
        session.clear()
        session.permanent = True
        session["user_email"] = user["email"]
        generate_csrf_token()

        flash(f"Welcome back, {user.get('full_name', 'Guest')}!", "success")
        if is_safe_redirect_url(next_url):
            return redirect(next_url)
        return redirect(url_for("post_login_redirect_for_role", role=user.get("role", "guest")))

    return render_template("login.html", next_url=next_url, email="")


@app.route("/post-login")
@login_required
def post_login_redirect():
    role = g.current_user.get("role", "guest")
    return redirect(url_for("post_login_redirect_for_role", role=role))


@app.route("/redirect/<role>")
@login_required
def post_login_redirect_for_role(role: str):
    actual_role = g.current_user.get("role", "guest")
    if actual_role == "admin":
        return redirect(url_for("admin_dashboard"))
    if actual_role == "staff":
        return redirect(url_for("staff_dashboard"))
    return redirect(url_for("rooms_catalog"))


@app.route("/logout", methods=["POST"])
def logout():
    """Clear user session safely via POST + CSRF."""
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("index"))


@app.route("/rooms", methods=["GET"])
def rooms_catalog():
    """Browse rooms and check live availability for a requested date range."""
    check_in_str = (request.args.get("check_in") or "").strip()
    check_out_str = (request.args.get("check_out") or "").strip()
    room_type_filter = (request.args.get("room_type") or "").strip()
    min_guests = request.args.get("guests", "1").strip()

    try:
        guests_needed = max(1, int(min_guests))
    except ValueError:
        guests_needed = 1

    night_dates = []
    date_error = None
    if check_in_str or check_out_str:
        try:
            _, _, night_dates = parse_stay_dates(check_in_str, check_out_str, require_future=True)
        except ValueError as exc:
            date_error = str(exc)

    rooms = []
    availability_map = {}
    aws_error = None

    try:
        all_rooms = scan_table_all(ROOMS_TABLE_NAME)
        all_rooms.sort(key=lambda r: str(r.get("room_number", r.get("room_id", ""))))

        for room in all_rooms:
            if room_type_filter and room.get("room_type") != room_type_filter:
                continue
            if int(room.get("capacity", 1)) < guests_needed:
                continue

            rid = room["room_id"]
            if room.get("occupancy_status") == "Maintenance":
                availability_map[rid] = (False, "Under Maintenance")
            elif night_dates:
                is_free = check_room_available_for_dates(rid, night_dates)
                availability_map[rid] = (
                    is_free,
                    "Available for Selected Dates" if is_free else "Already Reserved for Dates",
                )
            else:
                availability_map[rid] = (
                    True,
                    f"Current Status: {room.get('occupancy_status', 'Available')} (select dates to verify)",
                )

            rooms.append(room)
    except (ClientError, BotoCoreError) as exc:
        logger.error("Failed to query room availability: %s", exc)
        aws_error = "Unable to retrieve live room availability from Amazon DynamoDB."

    return render_template(
        "rooms.html",
        rooms=rooms,
        availability_map=availability_map,
        check_in=check_in_str,
        check_out=check_out_str,
        nights_count=len(night_dates),
        room_type_filter=room_type_filter,
        guests_needed=guests_needed,
        valid_room_types=VALID_ROOM_TYPES,
        date_error=date_error,
        aws_error=aws_error,
    )


@app.route("/rooms/<room_id>/book", methods=["GET", "POST"])
@login_required
def book_room(room_id: str):
    """
    Create a reservation using DynamoDB TransactWriteItems to lock every night
    atomically in BlissfulAbodes_RoomNights and prevent overbooking.
    """
    try:
        room = get_room_by_id(room_id)
    except (ClientError, BotoCoreError) as exc:
        logger.error("Failed to fetch room %s: %s", room_id, exc)
        flash("Unable to load room details from Amazon DynamoDB.", "error")
        return redirect(url_for("rooms_catalog"))

    if not room:
        abort(404, description="Room not found.")

    default_in = request.args.get("check_in") or (date.today() + timedelta(days=1)).isoformat()
    default_out = request.args.get("check_out") or (date.today() + timedelta(days=3)).isoformat()

    if request.method == "POST":
        check_in_str = request.form.get("check_in", "")
        check_out_str = request.form.get("check_out", "")
        special_requests = (request.form.get("special_requests") or "").strip()[:300]

        try:
            guests_count = int(request.form.get("guests_count", "1"))
        except ValueError:
            guests_count = 0

        if guests_count < 1 or guests_count > int(room.get("capacity", 1)):
            flash(
                f"Guest count must be between 1 and {int(room.get('capacity', 1))} for this room.",
                "error",
            )
            return render_template(
                "book_room.html",
                room=room,
                check_in=check_in_str,
                check_out=check_out_str,
                guests_count=guests_count or 1,
                special_requests=special_requests,
            )

        try:
            check_in_dt, check_out_dt, night_dates = parse_stay_dates(
                check_in_str, check_out_str, require_future=True
            )
        except ValueError as exc:
            flash(str(exc), "error")
            return render_template(
                "book_room.html",
                room=room,
                check_in=check_in_str,
                check_out=check_out_str,
                guests_count=guests_count,
                special_requests=special_requests,
            )

        nights = len(night_dates)
        price_per_night = Decimal(str(room.get("price_per_night", "0")))
        total_amount = (price_per_night * Decimal(nights)).quantize(Decimal("0.01"))
        booking_id = f"BK-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}"
        now = utc_now_iso()
        guest_email = g.current_user["email"]
        guest_name = g.current_user.get("full_name", "Guest")

        # Build atomic DynamoDB transaction:
        # 1. ConditionCheck: room exists & is not in Maintenance
        # 2. Put: booking item
        # 3..N+2. Put: one RoomNight lock per stay night with attribute_not_exists(room_id)
        transact_items = [
            {
                "ConditionCheck": {
                    "TableName": ROOMS_TABLE_NAME,
                    "Key": {"room_id": {"S": room_id}},
                    "ConditionExpression": "attribute_exists(room_id) AND occupancy_status <> :maint",
                    "ExpressionAttributeValues": {":maint": {"S": "Maintenance"}},
                }
            },
            {
                "Put": {
                    "TableName": BOOKINGS_TABLE_NAME,
                    "Item": {
                        "booking_id": {"S": booking_id},
                        "guest_email": {"S": guest_email},
                        "guest_name": {"S": guest_name},
                        "room_id": {"S": room_id},
                        "room_number": {"S": str(room.get("room_number", room_id))},
                        "room_type": {"S": str(room.get("room_type", "Standard"))},
                        "check_in_date": {"S": check_in_dt.isoformat()},
                        "check_out_date": {"S": check_out_dt.isoformat()},
                        "nights": {"N": str(nights)},
                        "guests_count": {"N": str(guests_count)},
                        "total_amount": {"N": str(total_amount)},
                        "status": {"S": "Confirmed"},
                        "special_requests": {"S": special_requests},
                        "sns_notification_status": {"S": "Pending publish"},
                        "sns_message_id": {"S": ""},
                        "created_at": {"S": now},
                        "updated_at": {"S": now},
                        "updated_by": {"S": guest_email},
                    },
                    "ConditionExpression": "attribute_not_exists(booking_id)",
                }
            },
        ]

        for stay_day in night_dates:
            transact_items.append(
                {
                    "Put": {
                        "TableName": ROOM_NIGHTS_TABLE_NAME,
                        "Item": {
                            "room_id": {"S": room_id},
                            "stay_date": {"S": stay_day},
                            "booking_id": {"S": booking_id},
                            "guest_email": {"S": guest_email},
                            "status": {"S": "Reserved"},
                            "created_at": {"S": now},
                        },
                        "ConditionExpression": "attribute_not_exists(room_id)",
                    }
                }
            )

        try:
            get_dynamodb_client().transact_write_items(TransactItems=transact_items)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code == "TransactionCanceledException":
                flash(
                    "Overbooking prevented: This room is already reserved for one or more "
                    "selected dates, or is currently under maintenance. Please choose other dates.",
                    "error",
                )
            else:
                logger.error("Booking transaction failed: %s", exc)
                flash("Could not complete reservation due to an AWS DynamoDB error.", "error")
            return render_template(
                "book_room.html",
                room=room,
                check_in=check_in_str,
                check_out=check_out_str,
                guests_count=guests_count,
                special_requests=special_requests,
            )
        except BotoCoreError as exc:
            logger.error("Booking SDK error: %s", exc)
            flash("Unable to reach Amazon DynamoDB. Please try again.", "error")
            return render_template(
                "book_room.html",
                room=room,
                check_in=check_in_str,
                check_out=check_out_str,
                guests_count=guests_count,
                special_requests=special_requests,
            )

        # Publish automated notifications via Amazon SNS (non-blocking for confirmed booking)
        guest_msg = (
            f"Blissful Abodes Reservation Confirmation\n"
            f"-----------------------------------------\n"
            f"Booking Reference: {booking_id}\n"
            f"Room: {room.get('room_number')} ({room.get('room_type')} - {room.get('title')})\n"
            f"Check-In: {check_in_dt.isoformat()}\n"
            f"Check-Out: {check_out_dt.isoformat()} ({nights} night(s))\n"
            f"Total Amount: {format_currency(total_amount)}\n"
            f"Status: Confirmed\n"
        )
        guest_sns = publish_guest_notification(
            guest_email=guest_email,
            event_type="BOOKING_CONFIRMED",
            subject=f"Blissful Abodes Confirmation: {booking_id}",
            message_body=guest_msg,
        )

        staff_msg = (
            f"New Reservation Recorded\n"
            f"Booking ID: {booking_id}\n"
            f"Room: {room.get('room_number')} ({room.get('room_type')})\n"
            f"Dates: {check_in_dt.isoformat()} to {check_out_dt.isoformat()} ({nights} nights)\n"
            f"Guests: {guests_count}\n"
        )
        publish_staff_alert(
            event_type="NEW_BOOKING",
            subject=f"Staff Alert: New Booking {booking_id} (Room {room.get('room_number')})",
            message_body=staff_msg,
        )

        # Persist honest SNS publish outcome back to the booking item
        try:
            bookings_table = get_dynamodb_resource().Table(BOOKINGS_TABLE_NAME)
            bookings_table.update_item(
                Key={"booking_id": booking_id},
                UpdateExpression="SET sns_notification_status = :st, sns_message_id = :mid",
                ExpressionAttributeValues={
                    ":st": guest_sns["status_text"],
                    ":mid": guest_sns["message_id"],
                },
            )
        except (ClientError, BotoCoreError) as exc:
            logger.warning("Could not update booking SNS status: %s", exc)

        if guest_sns["accepted"]:
            flash(
                f"Booking {booking_id} confirmed! Amazon SNS accepted the confirmation notice "
                f"(MessageId: {guest_sns['message_id']}). Note: email delivery requires a confirmed SNS subscription.",
                "success",
            )
        else:
            flash(
                f"Booking {booking_id} confirmed in DynamoDB! However, SNS notification was not sent: "
                f"{guest_sns['status_text']}",
                "warning",
            )
        return redirect(url_for("my_bookings"))

    return render_template(
        "book_room.html",
        room=room,
        check_in=default_in,
        check_out=default_out,
        guests_count=1,
        special_requests="",
    )


@app.route("/my-bookings", methods=["GET"])
@login_required
def my_bookings():
    """Display the signed-in user's bookings with ownership filtering."""
    from boto3.dynamodb.conditions import Key

    bookings = []
    aws_error = None
    try:
        bookings = query_gsi_all(
            BOOKINGS_TABLE_NAME,
            "guest_email-index",
            Key("guest_email").eq(g.current_user["email"]),
        )
        bookings.sort(key=lambda b: b.get("created_at", ""), reverse=True)
    except (ClientError, BotoCoreError) as exc:
        logger.error("Failed to fetch guest bookings: %s", exc)
        aws_error = "Could not load your bookings from Amazon DynamoDB."

    return render_template(
        "my_bookings.html",
        bookings=bookings,
        aws_error=aws_error,
    )


@app.route("/my-bookings/subscribe-sns", methods=["POST"])
@login_required
def subscribe_my_sns():
    """Allow an authenticated guest to request an SNS email subscription for their address."""
    ok, msg = subscribe_email_to_topic(
        SNS_BOOKING_TOPIC_ARN, g.current_user["email"], filter_recipient=True
    )
    if ok:
        try:
            get_dynamodb_resource().Table(USERS_TABLE_NAME).update_item(
                Key={"email": g.current_user["email"]},
                UpdateExpression="SET sns_subscribed = :val, updated_at = :now",
                ExpressionAttributeValues={":val": True, ":now": utc_now_iso()},
            )
        except (ClientError, BotoCoreError) as exc:
            logger.warning("Failed to update sns_subscribed flag: %s", exc)
    flash(msg, "info" if ok else "warning")
    return redirect(url_for("my_bookings"))


def cancel_booking_transaction(booking: dict, actor_email: str) -> Tuple[bool, str]:
    """
    Atomically transition a Confirmed booking to Cancelled and release all
    associated BlissfulAbodes_RoomNights locks so the room is immediately bookable.
    """
    if booking.get("status") != "Confirmed":
        return False, f"Only Confirmed bookings can be cancelled (current status: {booking.get('status')})."

    try:
        _, _, night_dates = parse_stay_dates(
            booking["check_in_date"], booking["check_out_date"], require_future=False
        )
    except ValueError as exc:
        return False, str(exc)

    now = utc_now_iso()
    transact_items = [
        {
            "Update": {
                "TableName": BOOKINGS_TABLE_NAME,
                "Key": {"booking_id": {"S": booking["booking_id"]}},
                "UpdateExpression": "SET #st = :cancelled, updated_at = :now, updated_by = :actor",
                "ConditionExpression": "#st = :confirmed",
                "ExpressionAttributeNames": {"#st": "status"},
                "ExpressionAttributeValues": {
                    ":cancelled": {"S": "Cancelled"},
                    ":confirmed": {"S": "Confirmed"},
                    ":now": {"S": now},
                    ":actor": {"S": actor_email},
                },
            }
        }
    ]

    for stay_day in night_dates:
        transact_items.append(
            {
                "Delete": {
                    "TableName": ROOM_NIGHTS_TABLE_NAME,
                    "Key": {
                        "room_id": {"S": booking["room_id"]},
                        "stay_date": {"S": stay_day},
                    },
                    "ConditionExpression": "attribute_not_exists(booking_id) OR booking_id = :bid",
                    "ExpressionAttributeValues": {":bid": {"S": booking["booking_id"]}},
                }
            }
        )

    try:
        get_dynamodb_client().transact_write_items(TransactItems=transact_items)
        return True, "Booking cancelled and room dates released."
    except ClientError as exc:
        logger.error("Cancel transaction failed for %s: %s", booking["booking_id"], exc)
        return False, "Could not cancel booking (status may have changed concurrently)."
    except BotoCoreError as exc:
        logger.error("AWS SDK error during cancel: %s", exc)
        return False, "Unable to reach Amazon DynamoDB."


@app.route("/bookings/<booking_id>/cancel", methods=["POST"])
@login_required
def cancel_booking(booking_id: str):
    """Cancel a booking with strict ownership or staff/admin authorization."""
    try:
        booking = get_booking_by_id(booking_id)
    except (ClientError, BotoCoreError) as exc:
        logger.error("Failed to retrieve booking %s: %s", booking_id, exc)
        flash("Unable to load booking from Amazon DynamoDB.", "error")
        return redirect(url_for("my_bookings"))

    if not booking:
        abort(404, description="Booking not found.")

    user_role = g.current_user.get("role", "guest")
    is_owner = booking.get("guest_email") == g.current_user["email"]
    if not is_owner and user_role not in ("staff", "admin"):
        abort(403, description="You can only cancel your own reservations.")

    ok, msg = cancel_booking_transaction(booking, g.current_user["email"])
    if ok:
        guest_sns = publish_guest_notification(
            guest_email=booking["guest_email"],
            event_type="BOOKING_CANCELLED",
            subject=f"Blissful Abodes Cancellation: {booking_id}",
            message_body=(
                f"Your reservation {booking_id} for Room {booking.get('room_number')} "
                f"({booking.get('check_in_date')} to {booking.get('check_out_date')}) "
                f"has been cancelled."
            ),
        )
        publish_staff_alert(
            event_type="BOOKING_CANCELLED",
            subject=f"Staff Alert: Booking Cancelled ({booking_id})",
            message_body=(
                f"Booking {booking_id} for Room {booking.get('room_number')} "
                f"({booking.get('check_in_date')} to {booking.get('check_out_date')}) "
                f"was cancelled. Room nights are now released."
            ),
        )
        flash(f"{msg} ({guest_sns['status_text']})", "success")
    else:
        flash(msg, "error")

    if user_role in ("staff", "admin") and request.form.get("return_to") == "staff":
        return redirect(url_for("staff_dashboard"))
    return redirect(url_for("my_bookings"))


# ---------------------------------------------------------------------------
# Staff Operations & Live Occupancy Dashboard
# ---------------------------------------------------------------------------
@app.route("/staff/dashboard", methods=["GET"])
@role_required("staff", "admin")
def staff_dashboard():
    """Live room occupancy board and active reservation management for staff."""
    status_filter = (request.args.get("status") or "").strip()
    booking_filter = (request.args.get("booking_status") or "").strip()

    rooms = []
    bookings = []
    summary = compute_occupancy_summary([])
    aws_error = None

    try:
        all_rooms = scan_table_all(ROOMS_TABLE_NAME)
        all_rooms.sort(key=lambda r: str(r.get("room_number", r.get("room_id", ""))))
        summary = compute_occupancy_summary(all_rooms)
        rooms = (
            [r for r in all_rooms if r.get("occupancy_status") == status_filter]
            if status_filter in VALID_OCCUPANCY_STATUSES
            else all_rooms
        )

        all_bookings = scan_table_all(BOOKINGS_TABLE_NAME)
        all_bookings.sort(key=lambda b: b.get("created_at", ""), reverse=True)
        bookings = (
            [b for b in all_bookings if b.get("status") == booking_filter]
            if booking_filter in VALID_BOOKING_STATUSES
            else all_bookings
        )
    except (ClientError, BotoCoreError) as exc:
        logger.error("Staff dashboard DynamoDB error: %s", exc)
        aws_error = "Unable to load live occupancy or booking records from Amazon DynamoDB."

    return render_template(
        "staff_dashboard.html",
        rooms=rooms,
        bookings=bookings,
        summary=summary,
        status_filter=status_filter,
        booking_filter=booking_filter,
        valid_occupancy_statuses=VALID_OCCUPANCY_STATUSES,
        valid_booking_statuses=VALID_BOOKING_STATUSES,
        high_occupancy_threshold=HIGH_OCCUPANCY_THRESHOLD,
        aws_error=aws_error,
    )


@app.route("/staff/rooms/<room_id>/status", methods=["POST"])
@role_required("staff", "admin")
def staff_update_room_status(room_id: str):
    """Update live room occupancy status with conflict guard."""
    new_status = (request.form.get("occupancy_status") or "").strip()
    if new_status not in VALID_OCCUPANCY_STATUSES:
        flash("Invalid occupancy status selected.", "error")
        return redirect(url_for("staff_dashboard"))

    try:
        room = get_room_by_id(room_id)
        if not room:
            abort(404, description="Room not found.")

        if room.get("current_booking_id") and new_status == "Available":
            flash(
                f"Cannot mark Room {room.get('room_number')} Available while booking "
                f"{room.get('current_booking_id')} is still Checked-In. Check out the guest first.",
                "error",
            )
            return redirect(url_for("staff_dashboard"))

        get_dynamodb_resource().Table(ROOMS_TABLE_NAME).update_item(
            Key={"room_id": room_id},
            UpdateExpression="SET occupancy_status = :st, updated_at = :now, updated_by = :actor",
            ExpressionAttributeValues={
                ":st": new_status,
                ":now": utc_now_iso(),
                ":actor": g.current_user["email"],
            },
        )

        if new_status == "Maintenance":
            publish_staff_alert(
                event_type="ROOM_MAINTENANCE",
                subject=f"Staff Alert: Room {room.get('room_number')} Marked Maintenance",
                message_body=f"Room {room.get('room_number')} ({room_id}) was placed under Maintenance.",
            )

        flash(f"Room {room.get('room_number')} status updated to {new_status}.", "success")
    except (ClientError, BotoCoreError) as exc:
        logger.error("Failed to update room %s status: %s", room_id, exc)
        flash("Failed to update room status in Amazon DynamoDB.", "error")

    return redirect(url_for("staff_dashboard"))


@app.route("/staff/bookings/<booking_id>/checkin", methods=["POST"])
@role_required("staff", "admin")
def staff_checkin(booking_id: str):
    """Atomically check in a Confirmed reservation and mark the room Occupied."""
    try:
        booking = get_booking_by_id(booking_id)
        if not booking:
            abort(404, description="Booking not found.")
        if booking.get("status") != "Confirmed":
            flash("Only Confirmed bookings can be checked in.", "error")
            return redirect(url_for("staff_dashboard"))

        now = utc_now_iso()
        get_dynamodb_client().transact_write_items(
            TransactItems=[
                {
                    "Update": {
                        "TableName": BOOKINGS_TABLE_NAME,
                        "Key": {"booking_id": {"S": booking_id}},
                        "UpdateExpression": "SET #st = :checkedin, updated_at = :now, updated_by = :actor",
                        "ConditionExpression": "#st = :confirmed",
                        "ExpressionAttributeNames": {"#st": "status"},
                        "ExpressionAttributeValues": {
                            ":checkedin": {"S": "CheckedIn"},
                            ":confirmed": {"S": "Confirmed"},
                            ":now": {"S": now},
                            ":actor": {"S": g.current_user["email"]},
                        },
                    }
                },
                {
                    "Update": {
                        "TableName": ROOMS_TABLE_NAME,
                        "Key": {"room_id": {"S": booking["room_id"]}},
                        "UpdateExpression": (
                            "SET occupancy_status = :occupied, current_booking_id = :bid, "
                            "updated_at = :now, updated_by = :actor"
                        ),
                        "ConditionExpression": "occupancy_status <> :occupied AND occupancy_status <> :maint",
                        "ExpressionAttributeValues": {
                            ":occupied": {"S": "Occupied"},
                            ":maint": {"S": "Maintenance"},
                            ":bid": {"S": booking_id},
                            ":now": {"S": now},
                            ":actor": {"S": g.current_user["email"]},
                        },
                    }
                },
            ]
        )

        # Check live occupancy percentage after check-in and trigger alert if threshold reached
        all_rooms = scan_table_all(ROOMS_TABLE_NAME)
        summary = compute_occupancy_summary(all_rooms)
        alert_body = (
            f"Guest checked in for Booking {booking_id} in Room {booking.get('room_number')}.\n"
            f"Live Hotel Occupancy: {summary['occupied']}/{summary['total_rooms']} "
            f"({summary['occupancy_pct']}%)."
        )
        if summary["occupancy_pct"] >= HIGH_OCCUPANCY_THRESHOLD:
            alert_body += f"\nALERT: Occupancy reached >= {HIGH_OCCUPANCY_THRESHOLD}% threshold!"

        publish_staff_alert(
            event_type="GUEST_CHECKIN",
            subject=f"Check-In: Room {booking.get('room_number')} ({summary['occupancy_pct']}% Occupied)",
            message_body=alert_body,
        )
        publish_guest_notification(
            guest_email=booking["guest_email"],
            event_type="CHECKIN_WELCOME",
            subject=f"Welcome to Blissful Abodes - Room {booking.get('room_number')}",
            message_body=(
                f"You are now checked in for booking {booking_id} in Room {booking.get('room_number')}. "
                f"Enjoy your stay!"
            ),
        )
        flash(f"Checked in {booking_id} — Room {booking.get('room_number')} is now Occupied.", "success")
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "TransactionCanceledException":
            flash(
                "Check-in blocked: Room is currently Occupied or under Maintenance, "
                "or booking status already changed.",
                "error",
            )
        else:
            logger.error("Check-in failed for %s: %s", booking_id, exc)
            flash("Check-in failed due to a DynamoDB error.", "error")
    except BotoCoreError as exc:
        logger.error("Check-in SDK error: %s", exc)
        flash("Unable to reach Amazon DynamoDB.", "error")

    return redirect(url_for("staff_dashboard"))


@app.route("/staff/bookings/<booking_id>/checkout", methods=["POST"])
@role_required("staff", "admin")
def staff_checkout(booking_id: str):
    """
    Atomically check out a CheckedIn reservation, set room to Cleaning, clear
    current_booking_id, and release any remaining future RoomNight locks.
    """
    try:
        booking = get_booking_by_id(booking_id)
        if not booking:
            abort(404, description="Booking not found.")
        if booking.get("status") != "CheckedIn":
            flash("Only CheckedIn bookings can be checked out.", "error")
            return redirect(url_for("staff_dashboard"))

        _, _, night_dates = parse_stay_dates(
            booking["check_in_date"], booking["check_out_date"], require_future=False
        )
        today_str = date.today().isoformat()
        future_nights = [d for d in night_dates if d >= today_str]
        now = utc_now_iso()

        transact_items = [
            {
                "Update": {
                    "TableName": BOOKINGS_TABLE_NAME,
                    "Key": {"booking_id": {"S": booking_id}},
                    "UpdateExpression": "SET #st = :checkedout, updated_at = :now, updated_by = :actor",
                    "ConditionExpression": "#st = :checkedin",
                    "ExpressionAttributeNames": {"#st": "status"},
                    "ExpressionAttributeValues": {
                        ":checkedout": {"S": "CheckedOut"},
                        ":checkedin": {"S": "CheckedIn"},
                        ":now": {"S": now},
                        ":actor": {"S": g.current_user["email"]},
                    },
                }
            },
            {
                "Update": {
                    "TableName": ROOMS_TABLE_NAME,
                    "Key": {"room_id": {"S": booking["room_id"]}},
                    "UpdateExpression": (
                        "SET occupancy_status = :cleaning, current_booking_id = :empty, "
                        "updated_at = :now, updated_by = :actor"
                    ),
                    "ExpressionAttributeValues": {
                        ":cleaning": {"S": "Cleaning"},
                        ":empty": {"S": ""},
                        ":now": {"S": now},
                        ":actor": {"S": g.current_user["email"]},
                    },
                }
            },
        ]

        for stay_day in future_nights:
            transact_items.append(
                {
                    "Delete": {
                        "TableName": ROOM_NIGHTS_TABLE_NAME,
                        "Key": {
                            "room_id": {"S": booking["room_id"]},
                            "stay_date": {"S": stay_day},
                        },
                        "ConditionExpression": "attribute_not_exists(booking_id) OR booking_id = :bid",
                        "ExpressionAttributeValues": {":bid": {"S": booking_id}},
                    }
                }
            )

        get_dynamodb_client().transact_write_items(TransactItems=transact_items)

        publish_staff_alert(
            event_type="GUEST_CHECKOUT",
            subject=f"Check-Out: Room {booking.get('room_number')} Ready for Cleaning",
            message_body=(
                f"Booking {booking_id} checked out from Room {booking.get('room_number')}. "
                f"Room status automatically set to Cleaning."
            ),
        )
        publish_guest_notification(
            guest_email=booking["guest_email"],
            event_type="CHECKOUT_RECEIPT",
            subject=f"Thank You for Staying at Blissful Abodes ({booking_id})",
            message_body=(
                f"Your stay for booking {booking_id} (Room {booking.get('room_number')}) "
                f"is complete. Total billed: {format_currency(booking.get('total_amount', 0))}."
            ),
        )
        flash(
            f"Checked out {booking_id}. Room {booking.get('room_number')} is now marked Cleaning.",
            "success",
        )
    except (ClientError, BotoCoreError, ValueError) as exc:
        logger.error("Check-out failed for %s: %s", booking_id, exc)
        flash("Could not complete check-out.", "error")

    return redirect(url_for("staff_dashboard"))


# ---------------------------------------------------------------------------
# Admin Centralized Role Management, Room CRUD & SNS Controls
# ---------------------------------------------------------------------------
@app.route("/admin/dashboard", methods=["GET"])
@role_required("admin")
def admin_dashboard():
    """Admin console for centralized RBAC in DynamoDB, Room CRUD, and SNS setup."""
    users = []
    rooms = []
    summary = compute_occupancy_summary([])
    aws_error = None

    try:
        users = scan_table_all(USERS_TABLE_NAME)
        users.sort(key=lambda u: (u.get("role", "guest"), u.get("email", "")))

        rooms = scan_table_all(ROOMS_TABLE_NAME)
        rooms.sort(key=lambda r: str(r.get("room_number", r.get("room_id", ""))))
        summary = compute_occupancy_summary(rooms)
    except (ClientError, BotoCoreError) as exc:
        logger.error("Admin dashboard DynamoDB error: %s", exc)
        aws_error = "Unable to load users or rooms from Amazon DynamoDB."

    return render_template(
        "admin_dashboard.html",
        users=users,
        rooms=rooms,
        summary=summary,
        valid_roles=VALID_ROLES,
        valid_room_types=VALID_ROOM_TYPES,
        booking_topic_masked=mask_arn(SNS_BOOKING_TOPIC_ARN),
        staff_topic_masked=mask_arn(SNS_STAFF_TOPIC_ARN),
        aws_error=aws_error,
    )


@app.route("/admin/users/create", methods=["POST"])
@role_required("admin")
def admin_create_user():
    """Create a staff, admin, or guest account directly in BlissfulAbodes_Users."""
    full_name = (request.form.get("full_name") or "").strip()
    email = normalize_email(request.form.get("email"))
    phone = (request.form.get("phone") or "").strip()[:25]
    role = (request.form.get("role") or "staff").strip()
    password = request.form.get("password") or ""

    if len(full_name) < 2 or not is_valid_email(email):
        flash("Provide a valid name and email address.", "error")
        return redirect(url_for("admin_dashboard"))
    if role not in VALID_ROLES:
        flash("Invalid role specified.", "error")
        return redirect(url_for("admin_dashboard"))
    if len(password) < 8:
        flash("Initial password must be at least 8 characters.", "error")
        return redirect(url_for("admin_dashboard"))

    now = utc_now_iso()
    try:
        get_dynamodb_resource().Table(USERS_TABLE_NAME).put_item(
            Item={
                "email": email,
                "user_id": str(uuid.uuid4()),
                "full_name": full_name[:80],
                "phone": phone,
                "password_hash": generate_password_hash(password),
                "role": role,
                "is_active": True,
                "sns_subscribed": False,
                "created_at": now,
                "updated_at": now,
                "updated_by": g.current_user["email"],
            },
            ConditionExpression="attribute_not_exists(email)",
        )
        flash(f"Created {role} account for {email}.", "success")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            flash(f"User {email} already exists.", "error")
        else:
            logger.error("Admin create user failed: %s", exc)
            flash("Could not create user in Amazon DynamoDB.", "error")
    except BotoCoreError as exc:
        logger.error("AWS SDK error creating user: %s", exc)
        flash("Unable to reach Amazon DynamoDB.", "error")

    return redirect(url_for("admin_dashboard"))


@app.route("/admin/users/role", methods=["POST"])
@role_required("admin")
def admin_update_user_role():
    """Update a user's role and active state in centralized DynamoDB RBAC."""
    target_email = normalize_email(request.form.get("target_email"))
    new_role = (request.form.get("role") or "").strip()
    is_active = request.form.get("is_active") == "true"

    if not is_valid_email(target_email) or new_role not in VALID_ROLES:
        flash("Invalid user email or role selection.", "error")
        return redirect(url_for("admin_dashboard"))

    if target_email == g.current_user["email"] and (new_role != "admin" or not is_active):
        flash("You cannot demote or suspend your own active administrator account.", "error")
        return redirect(url_for("admin_dashboard"))

    try:
        all_users = scan_table_all(USERS_TABLE_NAME)
        active_admins = [
            u for u in all_users if u.get("role") == "admin" and u.get("is_active", False)
        ]
        if (
            len(active_admins) <= 1
            and any(u["email"] == target_email for u in active_admins)
            and (new_role != "admin" or not is_active)
        ):
            flash("Cannot remove the last active administrator account.", "error")
            return redirect(url_for("admin_dashboard"))

        get_dynamodb_resource().Table(USERS_TABLE_NAME).update_item(
            Key={"email": target_email},
            UpdateExpression=(
                "SET #r = :role, is_active = :active, updated_at = :now, updated_by = :actor"
            ),
            ConditionExpression="attribute_exists(email)",
            ExpressionAttributeNames={"#r": "role"},
            ExpressionAttributeValues={
                ":role": new_role,
                ":active": is_active,
                ":now": utc_now_iso(),
                ":actor": g.current_user["email"],
            },
        )
        flash(
            f"Updated {target_email}: role={new_role}, active={is_active}. "
            "Takes effect immediately on their next request.",
            "success",
        )
    except ClientError as exc:
        logger.error("Failed to update role for %s: %s", target_email, exc)
        flash("Could not update user role in Amazon DynamoDB.", "error")
    except BotoCoreError as exc:
        logger.error("AWS SDK error updating role: %s", exc)
        flash("Unable to reach Amazon DynamoDB.", "error")

    return redirect(url_for("admin_dashboard"))


@app.route("/admin/rooms/create", methods=["POST"])
@role_required("admin")
def admin_create_room():
    """Add a new room to BlissfulAbodes_Rooms using conditional PutItem."""
    room_id = (request.form.get("room_id") or "").strip().upper()
    room_number = (request.form.get("room_number") or "").strip()
    room_type = (request.form.get("room_type") or "").strip()
    title = (request.form.get("title") or "").strip()
    description = (request.form.get("description") or "").strip()
    amenities_raw = (request.form.get("amenities") or "").strip()

    if not ROOM_ID_REGEX.match(room_id):
        flash("Room ID must be 2-20 alphanumeric/hyphen characters (e.g., RM-301).", "error")
        return redirect(url_for("admin_dashboard"))
    if room_type not in VALID_ROOM_TYPES or not room_number or not title:
        flash("Please provide a valid room number, type, and title.", "error")
        return redirect(url_for("admin_dashboard"))

    try:
        floor = int(request.form.get("floor", "1"))
        capacity = int(request.form.get("capacity", "2"))
        price_per_night = Decimal(str(request.form.get("price_per_night", "0"))).quantize(
            Decimal("0.01")
        )
    except (ValueError, InvalidOperation):
        flash("Floor, capacity, and price per night must be valid numbers.", "error")
        return redirect(url_for("admin_dashboard"))

    if floor < 1 or capacity < 1 or capacity > 10 or price_per_night <= 0:
        flash("Verify floor (>=1), capacity (1-10), and price (>0).", "error")
        return redirect(url_for("admin_dashboard"))

    amenities = [a.strip() for a in amenities_raw.split(",") if a.strip()][:12]
    now = utc_now_iso()

    try:
        get_dynamodb_resource().Table(ROOMS_TABLE_NAME).put_item(
            Item={
                "room_id": room_id,
                "room_number": room_number[:15],
                "floor": floor,
                "room_type": room_type,
                "title": title[:80],
                "description": description[:400],
                "price_per_night": price_per_night,
                "capacity": capacity,
                "amenities": amenities,
                "occupancy_status": "Available",
                "current_booking_id": "",
                "updated_at": now,
                "updated_by": g.current_user["email"],
            },
            ConditionExpression="attribute_not_exists(room_id)",
        )
        flash(f"Room {room_number} ({room_id}) added to inventory.", "success")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            flash(f"Room ID {room_id} already exists.", "error")
        else:
            logger.error("Failed to add room %s: %s", room_id, exc)
            flash("Could not create room in Amazon DynamoDB.", "error")
    except BotoCoreError as exc:
        logger.error("AWS SDK error creating room: %s", exc)
        flash("Unable to reach Amazon DynamoDB.", "error")

    return redirect(url_for("admin_dashboard"))


@app.route("/admin/rooms/<room_id>/delete", methods=["POST"])
@role_required("admin")
def admin_delete_room(room_id: str):
    """Delete a room only if vacant and no active reservations exist."""
    from boto3.dynamodb.conditions import Key

    try:
        room = get_room_by_id(room_id)
        if not room:
            abort(404, description="Room not found.")
        if room.get("occupancy_status") == "Occupied" or room.get("current_booking_id"):
            flash("Cannot delete an occupied room.", "error")
            return redirect(url_for("admin_dashboard"))

        bookings = query_gsi_all(BOOKINGS_TABLE_NAME, "room_id-index", Key("room_id").eq(room_id))
        active = [b for b in bookings if b.get("status") in ("Confirmed", "CheckedIn")]
        if active:
            flash(
                f"Cannot delete Room {room.get('room_number')}: {len(active)} active booking(s) exist.",
                "error",
            )
            return redirect(url_for("admin_dashboard"))

        get_dynamodb_resource().Table(ROOMS_TABLE_NAME).delete_item(
            Key={"room_id": room_id},
            ConditionExpression="occupancy_status <> :occ",
            ExpressionAttributeValues={":occ": "Occupied"},
        )
        flash(f"Room {room.get('room_number')} deleted.", "success")
    except (ClientError, BotoCoreError) as exc:
        logger.error("Failed to delete room %s: %s", room_id, exc)
        flash("Could not delete room from Amazon DynamoDB.", "error")

    return redirect(url_for("admin_dashboard"))


@app.route("/admin/sns/subscribe-staff", methods=["POST"])
@role_required("admin")
def admin_subscribe_staff_sns():
    """Subscribe a staff email to the Staff Alerts SNS topic (no FilterPolicy needed)."""
    staff_email = normalize_email(request.form.get("staff_email"))
    if not is_valid_email(staff_email):
        flash("Please enter a valid staff email address.", "error")
        return redirect(url_for("admin_dashboard"))

    ok, msg = subscribe_email_to_topic(
        SNS_STAFF_TOPIC_ARN, staff_email, filter_recipient=False
    )
    flash(msg, "info" if ok else "warning")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/sns/test-alert", methods=["POST"])
@role_required("admin")
def admin_test_sns_alert():
    """Publish a non-sensitive diagnostic alert to the Staff SNS topic."""
    res = publish_staff_alert(
        event_type="ADMIN_TEST_ALERT",
        subject="Blissful Abodes SNS Connectivity Test",
        message_body=(
            f"This is an operational SNS connectivity test triggered at {utc_now_iso()} "
            f"from region {AWS_REGION}."
        ),
    )
    flash(
        f"Test alert status: {res['status_text']}",
        "success" if res["accepted"] else "error",
    )
    return redirect(url_for("admin_dashboard"))


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------
@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(500)
def handle_http_error(error):
    code = getattr(error, "code", 500)
    description = getattr(error, "description", "An unexpected error occurred.")
    if code == 500:
        logger.exception("Unhandled application error")
        description = "An internal server error occurred. Check application logs for details."
    return render_template("error.html", code=code, message=description), code


# ---------------------------------------------------------------------------
# Secure Flask CLI Administrative Initialization Commands
# ---------------------------------------------------------------------------
@app.cli.command("init-admin")
@click.option(
    "--email",
    envvar="ADMIN_INIT_EMAIL",
    prompt="Administrator email",
    help="Email address for the initial admin user.",
)
@click.option(
    "--name",
    envvar="ADMIN_INIT_NAME",
    default="Hotel Administrator",
    show_default=True,
    help="Full name for the initial admin user.",
)
@click.option(
    "--password",
    envvar="ADMIN_INIT_PASSWORD",
    prompt=True,
    hide_input=True,
    confirmation_prompt=True,
    help="Password for the initial admin user (min 8 chars).",
)
def init_admin_command(email: str, name: str, password: str):
    """Create or promote the initial Admin user securely in BlissfulAbodes_Users."""
    clean_email = normalize_email(email)
    if not is_valid_email(clean_email):
        raise click.ClickException("Invalid administrator email address.")
    if len(password) < 8:
        raise click.ClickException("Password must be at least 8 characters.")

    now = utc_now_iso()
    table = get_dynamodb_resource().Table(USERS_TABLE_NAME)
    existing = get_user_by_email(clean_email)
    if existing:
        table.update_item(
            Key={"email": clean_email},
            UpdateExpression=(
                "SET #r = :role, is_active = :active, password_hash = :pw, "
                "updated_at = :now, updated_by = :actor"
            ),
            ExpressionAttributeNames={"#r": "role"},
            ExpressionAttributeValues={
                ":role": "admin",
                ":active": True,
                ":pw": generate_password_hash(password),
                ":now": now,
                ":actor": "flask-cli-init-admin",
            },
        )
        click.echo(f"Updated existing user {clean_email} to active admin role.")
    else:
        table.put_item(
            Item={
                "email": clean_email,
                "user_id": str(uuid.uuid4()),
                "full_name": name.strip()[:80],
                "phone": "",
                "password_hash": generate_password_hash(password),
                "role": "admin",
                "is_active": True,
                "sns_subscribed": False,
                "created_at": now,
                "updated_at": now,
                "updated_by": "flask-cli-init-admin",
            }
        )
        click.echo(f"Created initial admin account: {clean_email}")


@app.cli.command("seed-rooms")
def seed_rooms_command():
    """Seed synthetic sample rooms into BlissfulAbodes_Rooms without overwriting existing ones."""
    sample_rooms = [
        {
            "room_id": "RM-101",
            "room_number": "101",
            "floor": 1,
            "room_type": "Standard",
            "title": "Garden Courtyard Standard",
            "description": "Bright ground-floor queen room overlooking the tranquil courtyard garden.",
            "price_per_night": Decimal("119.00"),
            "capacity": 2,
            "amenities": ["Free Wi-Fi", "Queen Bed", "Work Desk", "Smart TV"],
        },
        {
            "room_id": "RM-102",
            "room_number": "102",
            "floor": 1,
            "room_type": "Standard",
            "title": "Twin Cozy Standard",
            "description": "Comfortable twin-bed standard room ideal for colleagues or solo travelers.",
            "price_per_night": Decimal("129.00"),
            "capacity": 2,
            "amenities": ["Free Wi-Fi", "Two Twin Beds", "Coffee Maker", "AC"],
        },
        {
            "room_id": "RM-201",
            "room_number": "201",
            "floor": 2,
            "room_type": "Deluxe",
            "title": "Skyline King Deluxe",
            "description": "Spacious second-floor king room featuring floor-to-ceiling city views.",
            "price_per_night": Decimal("179.00"),
            "capacity": 2,
            "amenities": ["Free Wi-Fi", "King Bed", "Balcony", "Espresso Bar"],
        },
        {
            "room_id": "RM-202",
            "room_number": "202",
            "floor": 2,
            "room_type": "Deluxe",
            "title": "Family Double Deluxe",
            "description": "Corner deluxe room with two double beds and seating lounge.",
            "price_per_night": Decimal("199.00"),
            "capacity": 4,
            "amenities": ["Free Wi-Fi", "Two Double Beds", "Mini Fridge", "Sofa"],
        },
        {
            "room_id": "RM-301",
            "room_number": "301",
            "floor": 3,
            "room_type": "Suite",
            "title": "Lakeside Junior Suite",
            "description": "Separate living area, soaking tub, and panoramic sunset terrace.",
            "price_per_night": Decimal("269.00"),
            "capacity": 3,
            "amenities": ["Free Wi-Fi", "King Bed", "Living Lounge", "Soaking Tub"],
        },
        {
            "room_id": "RM-302",
            "room_number": "302",
            "floor": 3,
            "room_type": "Suite",
            "title": "Signature Terrace Suite",
            "description": "Private wrap-around terrace, dining nook, and soundproof study.",
            "price_per_night": Decimal("299.00"),
            "capacity": 4,
            "amenities": ["Free Wi-Fi", "King Bed", "Private Terrace", "Dining Area"],
        },
        {
            "room_id": "RM-401",
            "room_number": "401",
            "floor": 4,
            "room_type": "Executive",
            "title": "Executive Penthouse Loft",
            "description": "Top-floor executive sanctuary with conference nook and butler pantry.",
            "price_per_night": Decimal("389.00"),
            "capacity": 4,
            "amenities": ["Free Wi-Fi", "King Bed", "Executive Lounge", "Workspace"],
        },
        {
            "room_id": "RM-402",
            "room_number": "402",
            "floor": 4,
            "room_type": "Executive",
            "title": "Presidential Cloud Suite",
            "description": "Flagship dual-bedroom suite with panoramic skyline views and spa bath.",
            "price_per_night": Decimal("449.00"),
            "capacity": 6,
            "amenities": ["Free Wi-Fi", "2 King Beds", "Spa Bath", "Private Lounge"],
        },
    ]

    table = get_dynamodb_resource().Table(ROOMS_TABLE_NAME)
    now = utc_now_iso()
    created, skipped = 0, 0
    for room in sample_rooms:
        item = {
            **room,
            "occupancy_status": "Available",
            "current_booking_id": "",
            "updated_at": now,
            "updated_by": "flask-cli-seed-rooms",
        }
        try:
            table.put_item(Item=item, ConditionExpression="attribute_not_exists(room_id)")
            created += 1
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                skipped += 1
            else:
                raise click.ClickException(f"DynamoDB error seeding {room['room_id']}: {exc}")

    click.echo(f"Seed complete: {created} room(s) created, {skipped} already existed.")


if __name__ == "__main__":
    # Development server only; use Gunicorn on EC2 (gunicorn -w 2 -b 0.0.0.0:5000 app:app)
    debug_mode = os.environ.get("FLASK_DEBUG", "false").strip().lower() == "true"
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
