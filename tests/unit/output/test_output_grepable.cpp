#include <cassert>
#include <sstream>
#include <string>

#include "output/output_grepable.hpp"
#include "output_test_fixture.hpp"

int main()
{
    skan::output::GrepableOutputWriter writer;
    skan::output::ScanReport report = skan::output::test::make_report();
    skan::portscan::PortResult ambiguous;
    ambiguous.target = report.hosts.front().address;
    ambiguous.port = {53U, skan::portscan::Protocol::Udp};
    ambiguous.probe = skan::portscan::ScanProbeType::Udp;
    ambiguous.state = skan::portscan::PortState::OpenOrFiltered;
    ambiguous.reason = skan::portscan::ScanReason::UdpTimeout;
    report.hosts.front().ports.push_back(ambiguous);
    report.warnings.push_back(std::string("invalid-utf8") + static_cast<char>(0x9b));
    std::ostringstream first;
    std::ostringstream second;
    assert(writer.write(report, first, skan::output::OutputContext{}) == skan::output::OutputStatus::Ok);
    assert(writer.write(report, second, skan::output::OutputContext{}) == skan::output::OutputStatus::Ok);
    assert(first.str() == second.str());
    assert(first.str().find("Host: address=\"192.0.2.10\"") <
           first.str().find("Host: address=\"192.0.2.20\""));
    assert(first.str().find("Port: target=\"192.0.2.20\" number=22") <
           first.str().find("Port: target=\"192.0.2.20\" number=80"));
    assert(first.str().find("Service:") != std::string::npos);
    assert(first.str().find("hostname=\"www.example.test\" tunnel=\"tls\" tls=true tls_version=\"TLS 1.3\"") != std::string::npos);
    assert(first.str().find("OS: address=\"192.0.2.20\"") != std::string::npos);
    assert(first.str().find("OSStatus: address=\"192.0.2.20\" family=ipv4 state=complete error=none confidence=0.91 probes=12 responses=7 timeouts=5 tcp_evidence=0") !=
           std::string::npos);
    assert(first.str().find("\\n") != std::string::npos);
    assert(first.str().find("\\\"") != std::string::npos);
    assert(first.str().find('\x1b') == std::string::npos);
    assert(first.str().find(static_cast<char>(0x9b)) == std::string::npos);
    assert(first.str().find("invalid-utf8?") != std::string::npos);
    assert(first.str().find("number=53 protocol=udp state=OPEN_OR_FILTERED probe=udp reason=UDP_TIMEOUT") !=
           std::string::npos);
    assert(first.str().find("open_or_filtered_ports=1") != std::string::npos);
    for (std::size_t start = 0U; start < first.str().size();) {
        const std::size_t end = first.str().find('\n', start);
        const std::size_t length = end == std::string::npos ? first.str().size() - start : end - start;
        assert(first.str().substr(start, length).find('\r') == std::string::npos);
        if (end == std::string::npos) {
            break;
        }
        start = end + 1U;
    }
    auto &service=report.hosts.front().services.front();
    service.service="prometheus";service.version="3.5.0";
    service.evidence=skan::detect::ProtocolEvidence{"prometheus-api-v1","structured","data.version","1.1",200U,true};
    std::ostringstream validated;
    assert(writer.write(report,validated,skan::output::OutputContext{})==skan::output::OutputStatus::Ok);
    assert(validated.str().find("prometheus-api-v1")!=std::string::npos);
    return 0;
}
