import json
import os
import matplotlib.pyplot as plt
from collections import Counter

def generate_graph():
    scan_dir = "data/scans/"
    port_counts = Counter()
   
    # 1. Parse all JSON reports
    if not os.path.exists(scan_dir):
        print("[!] No scan data found.")
        return

    for filename in os.listdir(scan_dir):
        if filename.endswith(".json"):
            with open(os.path.join(scan_dir, filename), 'r') as f:
                data = json.load(f)
                for asset in data:
                    for port_info in asset.get('open_ports', []):
                        port_label = f"{port_info['service']} ({port_info['port']})"
                        port_counts[port_label] += 1

    if not port_counts:
        print("[!] No open ports found in any reports.")
        return

    # 2. Sort data for the graph
    labels, values = zip(*sorted(port_counts.items(), key=lambda item: item[1], reverse=True))

    # 3. Create the Visualization
    plt.figure(figsize=(10, 6))
    colors = ['#ff4444' if 'SSH' in l or 'MySQL' in l or 'FTP' in l else '#33b5e5' for l in labels]
   
    plt.bar(labels, values, color=colors)
    plt.xlabel('Service (Port Number)')
    plt.ylabel('Frequency of Exposure')
    plt.title('Consolidated Attack Surface: Service Exposure Across Domains')
    plt.xticks(rotation=45)
    plt.grid(axis='y', linestyle='--', alpha=0.7)
   
    # Save the professional chart for the project report
    plt.tight_layout()
    plt.savefig('attack_surface_graph.png')
    print("[+] Graph generated and saved as 'attack_surface_graph.png'")
    plt.show()

if __name__ == "__main__":
    generate_graph()
