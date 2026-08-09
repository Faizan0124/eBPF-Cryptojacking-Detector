import streamlit as st
import pandas as pd
import json
import time

st.set_page_config(page_title="eBPF Security", layout="wide")
st.title("🛡️ eBPF Kernel Security Dashboard")
st.markdown("Real-time cryptojacking and network telemetry from kernel space.")

placeholder = st.empty()

def load_data():
    try:
        with open("security_alerts.json", "r") as f:
            # Only read lines that contain data to prevent JSON decode errors
            data = [json.loads(line) for line in f if line.strip()]
        
        df = pd.DataFrame(data)
        if not df.empty:
            # Convert timestamp to human-readable format
            df['timestamp'] = pd.to_datetime(df['timestamp'], unit='s').dt.strftime('%H:%M:%S')
        return df
    except FileNotFoundError:
        return pd.DataFrame()
    except json.JSONDecodeError:
        return pd.DataFrame()

while True:
    df = load_data()
    
    with placeholder.container():
        if df.empty:
            st.success("✅ System Secure. Waiting for telemetry...")
        else:
            # Split the data into two separate DataFrames
            threats_df = df[df['type'] == 'THREAT_KILLED']
            network_df = df[df['type'] == 'NETWORK']
            
            threats_count = len(threats_df)
            network_count = len(network_df)
            
            # Status Banner
            if threats_count > 0:
                st.error("🚨 MALICIOUS ACTIVITY DETECTED AND MITIGATED")
            else:
                st.info("📡 Monitoring Network Telemetry...")
            
            # Top-level Metrics
            col1, col2 = st.columns(2)
            col1.metric(label="Threats Terminated", value=threats_count)
            col2.metric(label="Outbound Connections", value=network_count)
            
            st.divider()
            
            # Table 1: Threats (High Priority)
            st.subheader("🚨 Terminated Threats")
            if not threats_df.empty:
                # Drop unnecessary columns for threats (like IP/Port since they are empty)
                clean_threats = threats_df.drop(columns=['ip', 'port', 'type'])
                st.dataframe(clean_threats.iloc[::-1], use_container_width=True, hide_index=True)
            else:
                st.success("No malicious processes detected.")
                
            st.write("") # Spacer
            
            # Table 2: Network Telemetry (General Monitoring)
            st.subheader("🌐 Network Telemetry")
            if not network_df.empty:
                # Drop unnecessary columns for network traffic
                clean_network = network_df.drop(columns=['type'])
                st.dataframe(clean_network.iloc[::-1], use_container_width=True, hide_index=True)
            else:
                st.write("No outbound connections recorded.")
            
    time.sleep(1)
