#include <iostream>
#include <fstream>
#include <csignal>
#include <cstring>
#include <sys/types.h>
#include <signal.h>
#include <arpa/inet.h>
#include <time.h>
#include <map>
#include <bpf/libbpf.h>
#include <bpf/bpf.h> // Required for bpf_map_update_elem and low-level map APIs
#include "cryptodetect.skel.h" 

enum event_type { EVENT_PROCESS = 1, EVENT_NETWORK = 2, EVENT_FILELESS = 3 };

struct security_event {
    enum event_type type;
    int pid;
    char comm[16];
    unsigned int daddr;
    unsigned short dport;
    unsigned long long cgroup_id;
    int is_threat;
};

static volatile bool exiting = false;
static std::map<int, int> process_network_velocity; 

static void sig_handler(int sig) { exiting = true; }

static int handle_event(void *ctx, void *data, size_t data_sz) {
    const struct security_event *event = static_cast<const security_event*>(data);
    std::ofstream logfile("security_alerts.json", std::ios_base::app);
    time_t now = time(NULL);
    
    bool terminate = event->is_threat;

    // Behavioral Heuristics: Rate limiting rapid outbound connection attempts
    if (event->type == EVENT_NETWORK) {
        process_network_velocity[event->pid]++;
        if (process_network_velocity[event->pid] > 50) {
            terminate = true;
            std::cout << "[BEHAVIORAL ALERT] Process " << event->pid << " flagged for rapid connections.\n";
        }
    }

    if (terminate) {
        std::cout << "[🚨 THREAT TERMINATED] " << event->comm 
                  << " | Container ID: " << event->cgroup_id << "\n";
        kill(event->pid, SIGKILL);
        
        logfile << "{\"timestamp\": " << now 
                << ", \"type\": \"THREAT_KILLED\", \"process\": \"" << event->comm 
                << "\", \"pid\": " << event->pid 
                << ", \"container_id\": \"" << event->cgroup_id << "\"}\n";
    }
    
    logfile.close();
    return 0;
}

int main() {
    struct cryptodetect_bpf *skel;
    struct ring_buffer *rb = NULL;
    int err;

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    skel = cryptodetect_bpf__open_and_load();
    if (!skel) return 1;

    // Inject Threat Intelligence into eBPF Hash Map
    int map_fd = bpf_map__fd(skel->maps.blocked_ips);
    unsigned int malicious_ip = inet_addr("185.12.34.56");
    int block_flag = 1;

    err = bpf_map_update_elem(map_fd, &malicious_ip, &block_flag, BPF_ANY);
    if (err) {
        std::cerr << "Failed to update threat intel map: " << err << "\n";
    } else {
        std::cout << "Injected dynamic threat intelligence blocklist into kernel map.\n";
    }

    err = cryptodetect_bpf__attach(skel);
    if (err) return 1;

    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
    if (!rb) return 1;

    std::ofstream init_log("security_alerts.json", std::ios_base::trunc);
    init_log.close();

    std::cout << "Enterprise Detector Active...\n";

    while (!exiting) {
        err = ring_buffer__poll(rb, 100);
        if (err == -EINTR) { err = 0; break; }
        if (err < 0) break;
    }

    ring_buffer__free(rb);
    cryptodetect_bpf__destroy(skel);
    return 0;
}
