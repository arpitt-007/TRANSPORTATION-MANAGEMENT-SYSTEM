#---------------------------MEMBER 1: EVA SHARMA-----------------------------#

# ------------------------------- Imports -------------------------------------
import os
import sys
import hashlib
import getpass
import traceback
import pandas as pd
from datetime import datetime, UTC

# --------------------------- Data Directory Setup ----------------------------
DATA_DIR = "tms_data"
os.makedirs(DATA_DIR, exist_ok=True)

USERS_FILE     = os.path.join(DATA_DIR, "users.csv")
VEHICLES_FILE  = os.path.join(DATA_DIR, "vehicles.csv")
ROUTES_FILE    = os.path.join(DATA_DIR, "routes.csv")
BOOKINGS_FILE  = os.path.join(DATA_DIR, "bookings.csv")
PAYMENTS_FILE  = os.path.join(DATA_DIR, "payments.csv")
LOG_FILE       = os.path.join(DATA_DIR, "tms_logs.txt")

# ---------------------------- Helper Functions -------------------------------
def ensure_csv(path, columns):
    """
    Ensure a CSV file exists with the given columns.
    If not, create it with an empty DataFrame.
    """
    if not os.path.exists(path):
        df = pd.DataFrame(columns=columns)
        df.to_csv(path, index=False)

def load_df(path):
    """Load a CSV file safely into a DataFrame."""
    if not os.path.exists(path):
        return pd.DataFrame()  
    return pd.read_csv(path)

def save_df(df, path):
    """Save DataFrame to CSV file."""
    df.to_csv(path, index=False)

def hash_password(password: str) -> str:
    """Return SHA256 hash of a password."""
    return hashlib.sha256(password.encode()).hexdigest()

def generate_id(prefix: str) -> str:
    """Generate a unique ID based on timestamp."""
    return f"{prefix}{int(datetime.now(UTC).timestamp() * 1000)}"

def log_action(user: str, action: str):
    """
    Append a user/system action to the log file.
    Includes UTC timestamp for audit trail.
    """
    ts = datetime.now(UTC).isoformat()
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"[{ts}] {user}: {action}\n")

# -------------------------- Initialize CSV Files -----------------------------
ensure_csv(USERS_FILE, ["user_id", "username", "password_hash", "role",
                        "created_at", "failed_attempts", "locked"])
ensure_csv(VEHICLES_FILE, ["vehicle_id", "number", "type", "capacity",
                           "booked_count", "created_at"])
ensure_csv(ROUTES_FILE, ["route_id", "from_city", "to_city", "vehicle_id",
                         "departure", "arrival", "fare", "created_at"])
ensure_csv(BOOKINGS_FILE, ["booking_id", "user_id", "route_id", "vehicle_id",
                           "seat_no", "passenger_name", "created_at", "status"])
ensure_csv(PAYMENTS_FILE, ["payment_id", "booking_id", "user_id", "amount",
                           "mode", "status", "timestamp"])

# --------------------------- Password Policy Check ---------------------------
def valid_password(pw: str) -> bool:
    """
    Enforce strong password:
    - Minimum 8 characters
    - Must contain at least one letter and one number
    """
    return len(pw) >= 8 and any(c.isalpha() for c in pw) and any(c.isdigit() for c in pw)

# ----------------------------- User Management -------------------------------
def register_user(username: str, password: str, role="client"):
    """
    Register a new user.
    Automatically hashes the password and enforces security rules.
    """
    users = load_df(USERS_FILE)
    if username in users.get("username", []):
        print("❌ Username already exists.")
        return None
    if not valid_password(password):
        print("❌ Weak password. Must include letters & digits (min length 8).")
        return None

    uid = generate_id("U")
    now = datetime.now(UTC).isoformat()
    new_user = {
        "user_id": uid,
        "username": username,
        "password_hash": hash_password(password),
        "role": role,
        "created_at": now,
        "failed_attempts": 0,
        "locked": False
    }

    users = pd.concat([users, pd.DataFrame([new_user])], ignore_index=True)
    save_df(users, USERS_FILE)
    log_action(username, f"Registered new {role}")
    print(f"✅ Registered {role} '{username}' successfully.")
    return uid


def authenticate(username: str, password: str):
    """
    Authenticate a user by comparing password hash.
    Includes lockout after 3 failed attempts.
    Now patched to handle missing/NaN 'failed_attempts' values safely.
    """
    users = load_df(USERS_FILE)
    rec = users[users["username"] == username]

    if rec.empty:
        print("❌ User not found.")
        return None

    row = rec.iloc[0]

    # Ensure failed_attempts column is numeric
    if pd.isna(row.get("failed_attempts")) or row.get("failed_attempts") == "":
        row["failed_attempts"] = 0

    # Check if account is locked
    if str(row["locked"]).lower() == "true":
        print("🚫 Account locked. Contact admin to unlock.")
        return None

    # If password correct
    if row["password_hash"] == hash_password(password):
        users.loc[rec.index, "failed_attempts"] = 0
        save_df(users, USERS_FILE)
        log_action(username, "Login successful")
        return row.to_dict()

    # Wrong password → increase failure count safely
    fails = int(row.get("failed_attempts") or 0) + 1
    locked = fails >= 3
    users.loc[rec.index, ["failed_attempts", "locked"]] = [fails, locked]
    save_df(users, USERS_FILE)

    log_action(username, f"Failed login attempt ({fails}x)")
    print("❌ Invalid credentials.")
    if locked:
        print("🚫 Account locked after 3 failed attempts.")
    return None



def unlock_user(username: str):
    """
    Admin function — unlock a user's account after lockout.
    """
    users = load_df(USERS_FILE)
    if username not in users["username"].values:
        print("❌ User not found.")
        return
    users.loc[users["username"] == username, ["failed_attempts", "locked"]] = [0, False]
    save_df(users, USERS_FILE)
    log_action("ADMIN", f"Unlocked user {username}")
    print(f"✅ User '{username}' has been unlocked.")


def view_locked_users():
    """Display all locked users for administrative review."""
    users = load_df(USERS_FILE)
    locked = users[users["locked"] == True]
    if locked.empty:
        print("✅ No locked users.")
    else:
        print("\nLocked Accounts:")
        print(locked[["user_id", "username"]].to_string(index=False))

def view_logs(user):
    """
    View logs for a specific user or all logs (if admin).
    """
    if not os.path.exists(LOG_FILE):
        print("❌ No logs available.")
        return

    with open(LOG_FILE, "r", encoding="utf-8") as f:
        lines = f.readlines()

    if user["role"] == "admin":
        print("=== System Logs ===")
        print("".join(lines[-50:]))  # Show last 50 entries
    else:
        user_logs = [line for line in lines if user["username"] in line]
        if user_logs:
            print("=== Your Recent Activities ===")
            print("".join(user_logs[-20:]))
        else:
            print("No personal logs yet.")

def login_flow():
    """Prompt for login credentials and route to correct portal."""
    username = input("Username: ")
    password = input_password()
    user = authenticate(username, password)
    if not user:
        return
    print(f"✅ Welcome, {user['username']} ({user['role']})!")
    if user["role"] == "admin":
        admin_portal(user)
    else:
        client_portal(user)

def input_password(prompt="Password: "):
    """Use getpass to securely input passwords from CLI."""
    return getpass.getpass(prompt)

#---------------------------MEMBER 2: DARSHAN LAMICHHANE-----------------------------#

# ----------------------------- Vehicle Management ----------------------------
def add_vehicle(number: str, vtype: str, capacity: int):
    """
    Add a new vehicle to the fleet.
    Each vehicle has a unique vehicle_id, type, and capacity.
    """
    vehicles = load_df(VEHICLES_FILE)
    if number in vehicles.get("number", []):
        print("❌ Vehicle with this number already exists.")
        return

    vid = generate_id("V")
    now = datetime.now(UTC).isoformat()
    new_vehicle = {
        "vehicle_id": vid,
        "number": number,
        "type": vtype,
        "capacity": int(capacity),
        "booked_count": 0,
        "created_at": now
    }

    vehicles = pd.concat([vehicles, pd.DataFrame([new_vehicle])], ignore_index=True)
    save_df(vehicles, VEHICLES_FILE)
    log_action("ADMIN", f"Added vehicle {number}")
    print(f"✅ Vehicle '{number}' ({vtype}) with {capacity} seats added successfully.")


# ----------------------------- Route Management ------------------------------
def add_route(from_city, to_city, vehicle_id, departure, arrival, fare):
    """
    Add a new route linked to a specific vehicle.
    Each route connects two cities and has a fare, departure, and arrival time.
    """
    routes = load_df(ROUTES_FILE)
    rid = generate_id("R")
    now = datetime.now(UTC).isoformat()

    new_route = {
        "route_id": rid,
        "from_city": from_city,
        "to_city": to_city,
        "vehicle_id": vehicle_id,
        "departure": departure,
        "arrival": arrival,
        "fare": float(fare),
        "created_at": now
    }

    routes = pd.concat([routes, pd.DataFrame([new_route])], ignore_index=True)
    save_df(routes, ROUTES_FILE)
    log_action("ADMIN", f"Added route {from_city} → {to_city}")
    print(f"✅ Route {from_city} → {to_city} added successfully.")


def view_routes():
    """Display all available routes."""
    routes = load_df(ROUTES_FILE)
    if routes.empty:
        print("❌ No routes available.")
    else:
        print("\nAvailable Routes:")
        print(routes[["route_id", "from_city", "to_city", "fare", "vehicle_id"]].to_string(index=False))


def view_vehicles():
    """Display all vehicles."""
    vehicles = load_df(VEHICLES_FILE)
    if vehicles.empty:
        print("❌ No vehicles found.")
    else:
        print("\nFleet Vehicles:")
        print(vehicles[["vehicle_id", "number", "type", "capacity", "booked_count"]].to_string(index=False))

def update_booked_count(vehicle_id: str, delta: int):
    """
    Adjust the booked seat count for a vehicle.
    Used during booking and cancellation to maintain seat integrity.
    """
    vehicles = load_df(VEHICLES_FILE)
    idx = vehicles[vehicles["vehicle_id"] == vehicle_id].index
    if len(idx) == 0:
        print("❌ Vehicle not found.")
        return False

    booked = int(vehicles.at[idx[0], "booked_count"])
    capacity = int(vehicles.at[idx[0], "capacity"])
    vehicles.at[idx[0], "booked_count"] = max(0, min(capacity, booked + delta))
    save_df(vehicles, VEHICLES_FILE)
    return True

def generate_revenue_report():
    """
    Admin report: total revenue, total refunds, and net income.
    """
    payments = load_df(PAYMENTS_FILE)
    if payments.empty:
        print("❌ No payment data found.")
        return

    total_revenue = payments[payments["amount"] > 0]["amount"].sum()
    total_refunds = abs(payments[payments["amount"] < 0]["amount"].sum())
    net_income = total_revenue - total_refunds

    print("\n=== REVENUE REPORT ===")
    print(f"Total Revenue: ₹{total_revenue:.2f}")
    print(f"Total Refunds: ₹{total_refunds:.2f}")
    print(f"Net Income: ₹{net_income:.2f}")

    log_action("ADMIN", "Viewed revenue report")


def route_utilization_report():
    """
    Admin report: show the number of bookings per route.
    """
    bookings = load_df(BOOKINGS_FILE)
    if bookings.empty:
        print("No bookings data available.")
        return

    print("\n=== ROUTE UTILIZATION REPORT ===")
    summary = bookings.groupby("route_id")["booking_id"].count().reset_index()
    summary.columns = ["Route ID", "Total Bookings"]
    print(summary.to_string(index=False))

    log_action("ADMIN", "Generated route utilization report")

def admin_portal(user):
    """
    Admin control panel:
    Manage vehicles, routes, view logs, unlock users, and generate reports.
    """
    while True:
        print("\n=== ADMIN PORTAL ===")
        print("1) Add Vehicle")
        print("2) Add Route")
        print("3) View Vehicles")
        print("4) View Routes")
        print("5) View Bookings")
        print("6) Cancel Booking")
        print("7) View Logs")
        print("8) View Locked Users")
        print("9) Unlock User")
        print("10) Revenue Report")
        print("11) Route Utilization Report")
        print("12) Add Driver")
        print("13) View Drivers")
        print("14) Update Driver")
        print("15) Delete Driver")
        print("16) Assign Driver to Vehicle")
        print("17) Unassign Driver")
        print("18) Logout")

        ch = input("Select: ").strip()

        if ch == "1":
            num = input("Vehicle Number: ")
            vtype = input("Vehicle Type: ")
            cap = input("Capacity: ")
            if not cap.isdigit():
                print("❌ Invalid capacity.")
                continue
            add_vehicle(num, vtype, int(cap))

        elif ch == "2":
            view_vehicles()
            vid = input("Vehicle ID: ")
            fc = input("From City: ")
            tc = input("To City: ")
            dep = input("Departure (YYYY-MM-DD HH:MM): ")
            arr = input("Arrival (YYYY-MM-DD HH:MM): ")
            fare = float(input("Fare: "))
            add_route(fc, tc, vid, dep, arr, fare)

        elif ch == "3":
            view_vehicles()

        elif ch == "4":
            view_routes()

        elif ch == "5":
            view_bookings()

        elif ch == "6":
            bid = input("Booking ID: ")
            uid = input("User ID: ")
            cancel_booking(bid, uid)

        elif ch == "7":
            view_logs(user)

        elif ch == "8":
            view_locked_users()

        elif ch == "9":
            uname = input("Enter username to unlock: ")
            unlock_user(uname)

        elif ch == "10":
            generate_revenue_report()

        elif ch == "11":
            route_utilization_report()

        elif ch == "12":
            name = input("Driver Name: ")
            license_no = input("License No: ")
            contact = input("Contact Number: ")
            add_driver(name, license_no, contact)

        elif ch == "13":
            view_drivers()

        elif ch == "14":
            did = input("Driver ID: ")
            update_driver(did)

        elif ch == "15":
            did = input("Driver ID: ")
            delete_driver(did)

        elif ch == "16":
            view_drivers()
            view_vehicles()
            did = input("Driver ID: ")
            vid = input("Vehicle ID: ")
            assign_driver(did, vid)

        elif ch == "17":
            view_drivers()
            did = input("Driver ID to unassign: ")
            unassign_driver(did)
        elif ch == "18":
            print("👋 Logging out of admin portal.")
            break

        else:
            print("❌ Invalid selection.")

#---------------------------MEMBER 3: SINHAYANA NARUKA-----------------------------#
def client_portal(user):
    """
    Client dashboard for viewing and booking routes.
    """
    while True:
        print("\n=== CLIENT PORTAL ===")
        print("1) Search Routes")
        print("2) Book Ticket")
        print("3) My Bookings")
        print("4) Cancel Booking")
        print("5) View Payments")
        print("6) My Profile")
        print("7) Logout")

        ch = input("Select: ").strip()

        if ch == "1":
            fc = input("From City: ")
            tc = input("To City: ")
            routes = load_df(ROUTES_FILE)
            if fc:
                routes = routes[routes["from_city"].str.lower() == fc.lower()]
            if tc:
                routes = routes[routes["to_city"].str.lower() == tc.lower()]

            if routes.empty:
                print("No matching routes found.")
            else:
                print(routes[["route_id", "from_city", "to_city", "fare"]].to_string(index=False))

        elif ch == "2":
            rid = input("Enter Route ID: ")
            passenger = input("Passenger Name: ")
            book_ticket(user["user_id"], rid, passenger)
            notify_booking(user, rid)

        elif ch == "3":
            view_bookings(user["user_id"])

        elif ch == "4":
            bid = input("Enter Booking ID: ")
            cancel_booking(bid, user["user_id"])
            notify_refund(user, bid)

        elif ch == "5":
            view_payments(user["user_id"])

        elif ch == "6":
            print("\n1) View Profile\n2) Update Profile")
            op = input("Select: ").strip()
            if op == "1":
                view_profile(user)
            elif op == "2":
                update_profile(user)
            else:
                print("Invalid option.")

        elif ch == "7":
            print("👋 Logging out...")
            break
        else:
            print("❌ Invalid selection.")


# ------------------------- Ensure Drivers CSV Exists --------------------------
DRIVERS_FILE = os.path.join(DATA_DIR, "drivers.csv")
ensure_csv(DRIVERS_FILE, ["driver_id", "name", "license_no", "contact",
                          "assigned_vehicle_id", "created_at"])

# ------------------------------- Add Driver ---------------------------------
def add_driver(name: str, license_no: str, contact: str):
    """
    Add a new driver record.
    """
    drivers = load_df(DRIVERS_FILE)
    if license_no in drivers.get("license_no", []):
        print("❌ Driver with this license number already exists.")
        return

    did = generate_id("D")
    now = datetime.now(UTC).isoformat()
    new_driver = {
        "driver_id": did,
        "name": name,
        "license_no": license_no,
        "contact": contact,
        "assigned_vehicle_id": "",
        "created_at": now
    }
    drivers = pd.concat([drivers, pd.DataFrame([new_driver])], ignore_index=True)
    save_df(drivers, DRIVERS_FILE)
    log_action("ADMIN", f"Added driver {name} (License: {license_no})")
    print(f"✅ Driver '{name}' added successfully.")


# ------------------------------ View Drivers ---------------------------------
def view_drivers():
    """
    Display all drivers and their assigned vehicles.
    """
    drivers = load_df(DRIVERS_FILE)
    if drivers.empty:
        print("❌ No drivers found.")
        return

    print("\n=== DRIVER LIST ===")
    print(drivers[["driver_id", "name", "license_no", "contact", "assigned_vehicle_id"]]
          .to_string(index=False))


# ----------------------------- Update Driver ---------------------------------
def update_driver(driver_id: str):
    """
    Update driver details (name, contact, or license).
    """
    drivers = load_df(DRIVERS_FILE)
    idx = drivers[drivers["driver_id"] == driver_id].index
    if len(idx) == 0:
        print("❌ Driver not found.")
        return

    name = input("New Name (leave blank to keep current): ").strip()
    license_no = input("New License No (blank to skip): ").strip()
    contact = input("New Contact (blank to skip): ").strip()

    if name:
        drivers.at[idx[0], "name"] = name
    if license_no:
        drivers.at[idx[0], "license_no"] = license_no
    if contact:
        drivers.at[idx[0], "contact"] = contact

    save_df(drivers, DRIVERS_FILE)
    log_action("ADMIN", f"Updated driver {driver_id}")
    print("✅ Driver details updated successfully.")


# ----------------------------- Delete Driver ---------------------------------
def delete_driver(driver_id: str):
    """
    Delete a driver (only if not assigned to any vehicle).
    """
    drivers = load_df(DRIVERS_FILE)
    rec = drivers[drivers["driver_id"] == driver_id]
    if rec.empty:
        print("❌ Driver not found.")
        return

    if str(rec.iloc[0]["assigned_vehicle_id"]).strip():
        print("🚫 Cannot delete a driver currently assigned to a vehicle.")
        return

    drivers = drivers[drivers["driver_id"] != driver_id]
    save_df(drivers, DRIVERS_FILE)
    log_action("ADMIN", f"Deleted driver {driver_id}")
    print("🗑️ Driver record deleted successfully.")


# --------------------------- Assign Driver to Vehicle ------------------------
def assign_driver(driver_id: str, vehicle_id: str):
    """
    Assign a driver to a vehicle (one-to-one link).
    """
    drivers = load_df(DRIVERS_FILE)
    vehicles = load_df(VEHICLES_FILE)

    d_idx = drivers[drivers["driver_id"] == driver_id].index
    v_idx = vehicles[vehicles["vehicle_id"] == vehicle_id].index

    if len(d_idx) == 0 or len(v_idx) == 0:
        print("❌ Invalid driver or vehicle ID.")
        return

    # Check if vehicle already has a driver
    if "assigned_driver_id" in vehicles.columns and \
       str(vehicles.loc[v_idx[0], "assigned_driver_id"]).strip():
        print("🚫 This vehicle already has a driver assigned.")
        return

    # Assign driver
    drivers.at[d_idx[0], "assigned_vehicle_id"] = vehicle_id

    # Add column to vehicle CSV if not exists
    if "assigned_driver_id" not in vehicles.columns:
        vehicles["assigned_driver_id"] = ""

    vehicles.at[v_idx[0], "assigned_driver_id"] = driver_id

    save_df(drivers, DRIVERS_FILE)
    save_df(vehicles, VEHICLES_FILE)
    log_action("ADMIN", f"Assigned driver {driver_id} → vehicle {vehicle_id}")
    print("✅ Driver assigned successfully 🚗")


# -------------------------- Unassign Driver from Vehicle ---------------------
def unassign_driver(driver_id: str):
    """
    Remove driver from assigned vehicle.
    """
    drivers = load_df(DRIVERS_FILE)
    vehicles = load_df(VEHICLES_FILE)

    d_idx = drivers[drivers["driver_id"] == driver_id].index
    if len(d_idx) == 0:
        print("❌ Driver not found.")
        return

    vehicle_id = str(drivers.loc[d_idx[0], "assigned_vehicle_id"]).strip()
    if not vehicle_id:
        print("⚠️ This driver is not assigned to any vehicle.")
        return

    # Unassign
    drivers.at[d_idx[0], "assigned_vehicle_id"] = ""

    if "assigned_driver_id" in vehicles.columns:
        vehicles.loc[vehicles["vehicle_id"] == vehicle_id, "assigned_driver_id"] = ""

    save_df(drivers, DRIVERS_FILE)
    save_df(vehicles, VEHICLES_FILE)
    log_action("ADMIN", f"Unassigned driver {driver_id} from vehicle {vehicle_id}")
    print("✅ Driver unassigned successfully.")


#---------------------------MEMBER 4: ARPIT KARNA-----------------------------#
def book_ticket(user_id: str, route_id: str, passenger_name: str):
    """
    Book a ticket for a user on a selected route.
    Automatically assigns the next available seat and triggers payment.
    """
    routes = load_df(ROUTES_FILE)
    route = routes[routes["route_id"] == route_id]
    if route.empty:
        print("❌ Invalid route.")
        return

    vehicle_id = route.iloc[0]["vehicle_id"]
    fare = float(route.iloc[0]["fare"])
    vehicles = load_df(VEHICLES_FILE)
    vehicle = vehicles[vehicles["vehicle_id"] == vehicle_id]

    if vehicle.empty:
        print("❌ Vehicle not found.")
        return

    capacity = int(vehicle.iloc[0]["capacity"])
    booked = int(vehicle.iloc[0]["booked_count"])
    if booked >= capacity:
        print("🚫 No seats available on this vehicle.")
        return

    seat = booked + 1
    update_booked_count(vehicle_id, +1)

    booking_id = generate_id("B")
    now = datetime.now(UTC).isoformat()

    bookings = load_df(BOOKINGS_FILE)
    new_booking = {
        "booking_id": booking_id,
        "user_id": user_id,
        "route_id": route_id,
        "vehicle_id": vehicle_id,
        "seat_no": seat,
        "passenger_name": passenger_name,
        "created_at": now,
        "status": "CONFIRMED"
    }

    bookings = pd.concat([bookings, pd.DataFrame([new_booking])], ignore_index=True)
    save_df(bookings, BOOKINGS_FILE)
    print(f"🎟 Seat {seat} booked for {passenger_name}. Fare: ₹{fare:.2f}")

    # Trigger payment (handled in Part 3)
    from time import sleep
    sleep(0.5)
    print("\nProceeding to payment module...\n")
    record_payment(booking_id, user_id, fare, mode="CARD")
    print("✅ Booking and payment recorded successfully.")
    log_action(user_id, f"Booked seat {seat} on route {route_id}")


def cancel_booking(booking_id: str, user_id: str):
    """
    Cancel an existing booking and process refund.
    """
    bookings = load_df(BOOKINGS_FILE)
    idx = bookings[bookings["booking_id"] == booking_id].index
    if len(idx) == 0:
        print("❌ Booking not found.")
        return

    row = bookings.loc[idx[0]]
    if row["status"] == "CANCELLED":
        print("⚠️ Booking already cancelled.")
        return

    update_booked_count(row["vehicle_id"], -1)
    bookings.at[idx[0], "status"] = "CANCELLED"
    save_df(bookings, BOOKINGS_FILE)

    # Refund logic (Part 3)
    route_df = load_df(ROUTES_FILE)
    route = route_df[route_df["route_id"] == row["route_id"]]
    if not route.empty:
        refund_payment(booking_id, user_id, route.iloc[0]["fare"])

    log_action(user_id, f"Cancelled booking {booking_id}")
    print("✅ Booking cancelled and refund issued successfully.")


def view_bookings(user_id: str = None):
    """
    View all bookings (for admin or individual user).
    """
    bookings = load_df(BOOKINGS_FILE)
    if bookings.empty:
        print("❌ No bookings found.")
        return

    if user_id:
        bookings = bookings[bookings["user_id"] == user_id]

    if bookings.empty:
        print("No bookings for this user.")
    else:
        print(bookings[["booking_id", "route_id", "seat_no", "status", "passenger_name"]].to_string(index=False))

# ----------------------------- Payment Handling ------------------------------
def record_payment(booking_id: str, user_id: str, amount: float, mode: str, status="SUCCESS"):
    """
    Record a new payment transaction.
    Each payment entry stores positive (payment) or negative (refund) amounts.
    """
    payments = load_df(PAYMENTS_FILE)
    pid = generate_id("P")
    now = datetime.now(UTC).isoformat()

    new_payment = {
        "payment_id": pid,
        "booking_id": booking_id,
        "user_id": user_id,
        "amount": amount,
        "mode": mode.upper(),
        "status": status,
        "timestamp": now
    }

    payments = pd.concat([payments, pd.DataFrame([new_payment])], ignore_index=True)
    save_df(payments, PAYMENTS_FILE)
    log_action(user_id, f"Payment {pid}: {status} | {mode} | ₹{amount:.2f}")


def refund_payment(booking_id: str, user_id: str, amount: float):
    """
    Process refund for a cancelled booking.
    Records a negative transaction.
    """
    record_payment(booking_id, user_id, -abs(amount), "REFUND", status="REFUNDED")
    log_action(user_id, f"Issued refund for booking {booking_id} (₹{amount})")


def view_payments(user_id=None):
    """
    View all payment transactions.
    Admins can see all; clients see their own.
    """
    payments = load_df(PAYMENTS_FILE)
    if payments.empty:
        print("❌ No payments recorded.")
        return

    if user_id:
        payments = payments[payments["user_id"] == user_id]

    if payments.empty:
        print("No transactions for this user.")
    else:
        print(payments[["payment_id", "booking_id", "amount", "mode", "status", "timestamp"]].to_string(index=False))
    
# -------------------------- Notification Utilities ---------------------------
def notify_user(username: str, message: str):
    """
    Simulate sending a notification to the user (console-based).
    """
    ts = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")
    print(f"\n🔔 Notification for {username} @ {ts}: {message}")
    log_action(username, f"NOTIFY: {message}")


# Example notifications for major events
def notify_booking(user, booking_id):
    notify_user(user["username"], f"Booking {booking_id} confirmed! Thank you for using TMS.")


def notify_refund(user, booking_id):
    notify_user(user["username"], f"Refund processed for booking {booking_id}. Amount will reflect shortly.")

# ---------------------------- User Profile Section ---------------------------
def view_profile(user):
    """
    Display the user's basic profile, booking history, and total expenditure.
    """
    print(f"\n=== PROFILE: {user['username']} ({user['role']}) ===")
    bookings = load_df(BOOKINGS_FILE)
    payments = load_df(PAYMENTS_FILE)

    # Total bookings & spending
    user_bookings = bookings[bookings["user_id"] == user["user_id"]]
    total_spent = payments[
        (payments["user_id"] == user["user_id"]) & (payments["amount"] > 0)
    ]["amount"].sum()

    print(f"Total Trips: {len(user_bookings)} | Total Spent: ₹{total_spent:.2f}")

    if not user_bookings.empty:
        print("\nRecent Bookings:")
        print(user_bookings[["booking_id", "route_id", "status"]].tail(5).to_string(index=False))
    else:
        print("No bookings found for this user.")

    # Optional: Summary analytics
    if len(user_bookings) > 0:
        route_counts = user_bookings["route_id"].value_counts()
        top_route = route_counts.index[0]
        print(f"\nMost Frequently Travelled Route ID: {top_route}")


def update_profile(user):
    """
    Allow a user to change their username or password securely.
    """
    users = load_df(USERS_FILE)
    idx = users[users["user_id"] == user["user_id"]].index

    if len(idx) == 0:
        print("❌ User not found in database.")
        return

    print("\nProfile Update Options:")
    print("1) Change Username")
    print("2) Change Password")
    choice = input("Select: ").strip()

    if choice == "1":
        new_username = input("Enter new username: ").strip()
        if not new_username:
            print("Invalid username.")
            return
        users.at[idx[0], "username"] = new_username
        log_action(user["username"], "Changed username")
        print("✅ Username updated successfully.")

    elif choice == "2":
        new_password = getpass.getpass("Enter new password: ")
        if not valid_password(new_password):
            print("❌ Weak password. Use letters & digits, min length 8.")
            return
        users.at[idx[0], "password_hash"] = hash_password(new_password)
        log_action(user["username"], "Changed password")
        print("✅ Password updated successfully.")

    else:
        print("Invalid choice.")

    save_df(users, USERS_FILE)
    notify_user(user["username"], "Profile updated successfully!")

def main_menu():
    """
    Entry menu for the Transportation Management System.
    Provides options to register, login, or exit.
    """
    while True:
        print("\n==============================")
        print("🚍 TRANSPORTATION MANAGEMENT SYSTEM v2")
        print("==============================")
        print("1) Login")
        print("2) Register (Client)")
        print("3) Exit")

        choice = input("Select an option: ").strip()
        if choice == "1":
            login_flow()
        elif choice == "2":
            username = input("Enter username: ")
            password = input_password()
            register_user(username, password, role="client")
        elif choice == "3":
            print("👋 Thank you for using TMS. Goodbye!")
            sys.exit(0)
        else:
            print("❌ Invalid option. Try again.")

# ------------------------------- Main Entry ----------------------------------
 # Ensure at least one admin exists
users = load_df(USERS_FILE)
if users.empty or users[users["role"] == "admin"].empty:
    print("⚙️  No admin found. Let's create one now.")
    u = input("Admin username: ")
    p = input_password()
    register_user(u, p, "admin")
main_menu()