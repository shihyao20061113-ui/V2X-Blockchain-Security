import streamlit as st
from datetime import datetime

from app.database import init_db
from app.services.ledger import LocalLedger

import json
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

# 網頁基本設定
st.set_page_config(
    page_title="V2X Security Dashboard",
    page_icon="",
    layout="wide"
)

# 初始化資料庫
init_db()
ledger = LocalLedger()

# 取得資料
# ?????? FastAPI ? Hyperledger Fabric ??
try:
    with urlopen(
        "http://127.0.0.1:8000/vehicles",
        timeout=10
    ) as response:
        vehicles = json.loads(
            response.read().decode("utf-8")
        )

    if not isinstance(vehicles, list):
        raise ValueError("Invalid vehicle list response")

except (HTTPError, URLError, TimeoutError, ValueError,
        json.JSONDecodeError) as error:
    st.error(f"Cannot load vehicle data from Fabric: {error}")
    vehicles = []

# ???????????? SQLite
messages = ledger.list_messages()
events = ledger.list_events()
# ==========================================
# 取得 Hyperledger Fabric 安全事件
# ==========================================

fabric_events = []
fabric_connection = False

for vehicle in vehicles:

    vehicle_id = vehicle["vehicle_id"]

    try:
        with urlopen(
            f"http://127.0.0.1:8000/fabric/vehicles/{vehicle_id}/security-events",
            timeout=5
        ) as response:
            fabric_connection = True
            result = json.loads(
                response.read().decode("utf-8")
            )

            fabric_events.extend(
                result.get("events", [])
            )

    except (HTTPError, URLError, TimeoutError) as error:

        print(
            f"Fabric query failed for {vehicle_id}: {error}"
        )
# 標題
st.title("V2X Security Monitoring System")
st.caption("Autonomous Vehicle Identity & Message Security")
# 車輛註冊功能
st.subheader("Register New Vehicle")

with st.form("vehicle_registration"):
    new_vehicle_id = st.text_input(
        "Vehicle ID",
        placeholder="例如：CAR_WEB_003"
    )

    submitted = st.form_submit_button(
        "Register Vehicle"
    )

    if submitted:
        if not new_vehicle_id.strip():
            st.error("Please enter a Vehicle ID.")

        else:
            request_data = {
                "vehicle_id": new_vehicle_id.strip()
            }

            request = Request(
                "http://127.0.0.1:8000/simulator/vehicles",
                data=json.dumps(request_data).encode("utf-8"),
                headers={
                    "Content-Type": "application/json"
                },
                method="POST"
            )

            try:
                with urlopen(request, timeout=5) as response:
                    result = json.loads(
                        response.read().decode("utf-8")
                    )

                st.success(
                    f"Vehicle {result['vehicle_id']} registered successfully!"
                )
                st.rerun()

            except HTTPError as error:
                error_data = json.loads(
                    error.read().decode("utf-8")
                )
                st.error(
                    f"Registration failed: {error_data.get('detail', 'Unknown error')}"
                )

            except URLError:
                st.error(
                    "Cannot connect to FastAPI. Please check whether the backend is running."
                )

if st.button("Refresh Data"):
    st.rerun()

st.divider()

# 統計資料
total_vehicles = len(vehicles)
active_vehicles = sum(
    1 for v in vehicles if v["status"] == "ACTIVE"
)
revoked_vehicles = sum(
    1 for v in vehicles if v["status"] == "REVOKED"
)
total_messages = len(messages)
total_events = len(events)

col1, col2, col3, col4, col5 = st.columns(5)

col1.metric("Total Vehicles", total_vehicles)
col2.metric("Active Vehicles", active_vehicles)
col3.metric("Revoked Vehicles", revoked_vehicles)
col4.metric("Verified Messages", sum(
    1 for m in messages if m["verified"] == 1
))
col5.metric("Security Events", total_events)

# ==========================================
# Security Analytics
# ==========================================

st.divider()
st.subheader("Security Analytics")

chart_col1, chart_col2 = st.columns(2)

# 車輛狀態統計
with chart_col1:

    st.markdown("### Vehicle Status Distribution")

    suspended_vehicles = sum(
        1 for v in vehicles if v["status"] == "SUSPENDED"
    )

    status_data = {
        "Status": ["ACTIVE", "SUSPENDED", "REVOKED"],
        "Count": [
            active_vehicles,
            suspended_vehicles,
            revoked_vehicles
        ]
    }

    st.bar_chart(
        status_data,
        x="Status",
        y="Count",
        horizontal=True
    )

# 攻擊類型統計
with chart_col2:

    st.markdown("### Attack Type Distribution")

    attack_counts = {}

    for event in events:
        event_type = event["event_type"]

        attack_counts[event_type] = (
            attack_counts.get(event_type, 0) + 1
        )

    if attack_counts:

        attack_name_map = {
            "INVALID_SIGNATURE": "Invalid Signature",
            "INVALID_STATUS": "Invalid Status",
            "REPLAY_ATTACK": "Replay Attack",
            "UNKNOWN_VEHICLE": "Unknown Vehicle"
        }

        attack_data = {
            "Attack Type": [
                attack_name_map.get(name, name)
                for name in attack_counts.keys()
            ],
            "Count": list(attack_counts.values())
        }

        st.bar_chart(
            attack_data,
            x="Attack Type",
            y="Count",
            horizontal=True
        )

    else:
        st.info("No attack events recorded.")


# Fabric 區塊鏈統計
st.divider()
st.subheader("Hyperledger Fabric Blockchain")

fabric_col1, fabric_col2, fabric_col3 = st.columns(3)

fabric_col1.metric(
    "Fabric Connection",
    "Connected" if fabric_connection else "Check Connection"
)

fabric_col2.metric(
    "On-chain Security Events",
    len(fabric_events)
)

fabric_col3.metric(
    "Vehicles with On-chain Events",
    len(set(e["vehicle_id"] for e in fabric_events))
)


st.divider()

# 車輛管理
st.subheader("Vehicle Management")

if vehicles:
    st.dataframe(
        [
            {
                "Vehicle ID": v["vehicle_id"],
                "Status": v["status"],
                "Created At": datetime.fromtimestamp(
                    v["created_at"]
                ).strftime("%Y-%m-%d %H:%M:%S")
            }
            for v in vehicles
        ],
        use_container_width=True,
        hide_index=True
    )
else:
    st.info("No vehicles registered.")
# 車輛狀態管理
st.subheader("Vehicle Status Management")

if vehicles:
    vehicle_options = [
        v["vehicle_id"] for v in vehicles
    ]

    with st.form("vehicle_status_form"):

        selected_vehicle = st.selectbox(
            "Select Vehicle",
            vehicle_options
        )

        new_status = st.selectbox(
            "Select New Status",
            ["ACTIVE", "SUSPENDED", "REVOKED"]
        )

        update_button = st.form_submit_button(
            "Update Vehicle Status"
        )

        if update_button:

            request_data = {
                "status": new_status
            }

            request = Request(
                f"http://127.0.0.1:8000/vehicles/{selected_vehicle}/status",
                data=json.dumps(request_data).encode("utf-8"),
                headers={
                    "Content-Type": "application/json"
                },
                method="PATCH"
            )

            try:
                with urlopen(request, timeout=5) as response:
                    result = json.loads(
                        response.read().decode("utf-8")
                    )

                st.success(result["message"])
                st.rerun()

            except HTTPError as error:
                error_data = json.loads(
                    error.read().decode("utf-8")
                )
                st.error(
                    error_data.get("detail", "Update failed")
                )

            except URLError:
                st.error(
                    "Cannot connect to FastAPI."
                )

else:
    st.info("Please register a vehicle first.")

st.divider()

# V2X 訊息紀錄
st.subheader("V2X Message Records")

if messages:
    st.dataframe(
        [
            {
                "ID": m["id"],
                "Vehicle ID": m["vehicle_id"],
                "Message ID": m["message_id"],
                "Timestamp": datetime.fromtimestamp(
                    m["timestamp"]
                ).strftime("%Y-%m-%d %H:%M:%S"),
                "Verified": "Success" if m["verified"] else "Failed"
            }
            for m in messages
        ],
        use_container_width=True,
        hide_index=True
    )
else:
    st.info("No messages recorded.")

st.divider()

# ==========================================
# Latest Security Events Monitoring
# ==========================================

st.divider()
st.subheader("Latest Security Events")
st.caption("Showing the 10 most recent security events")

if events:

    latest_events = sorted(
        events,
        key=lambda e: e["created_at"],
        reverse=True
    )[:10]

    st.dataframe(
        [
            {
                "Vehicle ID": e["vehicle_id"],
                "Attack Type": e["event_type"],
                "Description": e["description"],
                "Detection Time": datetime.fromtimestamp(
                    e["created_at"]
                ).strftime("%Y-%m-%d %H:%M:%S"),
                "Result": "Rejected"
            }
            for e in latest_events
        ],
        use_container_width=True,
        hide_index=True
    )

else:
    st.success("No security events detected.")


# 安全事件
st.subheader("Security Event Logs")

if events:
    st.dataframe(
        [
            {
                "Vehicle ID": e["vehicle_id"],
                "Event Type": e["event_type"],
                "Description": e["description"],
                "Time": datetime.fromtimestamp(
                    e["created_at"]
                ).strftime("%Y-%m-%d %H:%M:%S")
            }
            for e in events
        ],
        use_container_width=True,
        hide_index=True
    )
else:
    st.success("No security events recorded.")
# ==========================================
# Hyperledger Fabric 上鏈事件紀錄
# ==========================================

st.divider()
st.subheader("Blockchain Security Event Records")

if fabric_events:

    st.dataframe(
        [
            {
                "Event ID": e["event_id"],
                "Vehicle ID": e["vehicle_id"],
                "Event Type": e["event_type"],
                "Blockchain Timestamp": e["timestamp"],
                "SHA-256 Hash": e["message_hash"]
            }
            for e in fabric_events
        ],
        use_container_width=True,
        hide_index=True
    )

else:
    st.info("No on-chain security events found.")
