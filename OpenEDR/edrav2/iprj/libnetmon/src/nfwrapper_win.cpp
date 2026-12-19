//
// edrav2.libnetmon
//
// Author: Podpruzhnikov Yury (15.10.2019)
// Reviewer:
//
///
/// @file HydraDragonFirewall named-pipe network telemetry source
///
#include "pch_win.h"
#include "nfwrapper_win.h"
#include "owlyshield_integration.h"

#include <array>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <algorithm>
#include <cctype>
#include <limits>

#undef CMD_COMPONENT
#define CMD_COMPONENT "netmon"

namespace cmd {
namespace netmon {
namespace win {

namespace {

std::wstring getCurrentExecutablePath()
{
	std::wstring result(32768, L'\0');
	const auto nLength = ::GetModuleFileNameW(nullptr, result.data(), static_cast<DWORD>(result.size()));
	if (nLength == 0)
		return {};

	result.resize(nLength);
	return result;
}

AddressFamily detectAddressFamily(const std::string& sIp)
{
	return sIp.find(':') == std::string::npos ? AddressFamily::Inet : AddressFamily::Inet6;
}

/// Forward a raw firewall telemetry line to Owlyshield via the in-process FFI
/// channel. The former global named pipe has been removed so no other usermode
/// process can inject events into the behavior engine.
void forwardRawTelemetryToOwlyshield(const std::string& sLine)
{
	if (sLine.empty())
		return;

	if (!cmd::win::OwlyshieldIngestFirewallPackedData(sLine))
		LOGLVL(Trace, "Failed to forward firewall packed data to Owlyshield");
}

IpProtocol convertProtocol(const Variant& vProtocol)
{
	if (!vProtocol.isString())
		return IpProtocol::Unknown;

	const auto sProtocol = std::string(vProtocol);
	if (boost::algorithm::iequals(sProtocol, "TCP"))
		return IpProtocol::Tcp;
	if (boost::algorithm::iequals(sProtocol, "UDP"))
		return IpProtocol::Udp;

	return IpProtocol::Unknown;
}

bool parseUint32Strict(const std::string& sVal, uint32_t& nOut)
{
	auto sTrim = sVal;
	boost::algorithm::trim(sTrim);
	if (sTrim.empty() || !std::all_of(sTrim.begin(), sTrim.end(), [](unsigned char c) { return ::isdigit(c) != 0; }))
		return false;
	try
	{
		const unsigned long ulVal = std::stoul(sTrim);
		if (ulVal > (std::numeric_limits<uint32_t>::max)())
			return false;
		nOut = static_cast<uint32_t>(ulVal);
		return true;
	}
	catch (...)
	{
		return false;
	}
}

uint16_t parsePortStrict(const std::string& sVal, uint16_t nDefault)
{
	uint32_t nPort = 0;
	if (!parseUint32Strict(sVal, nPort) || nPort > 65535)
		return nDefault;
	return static_cast<uint16_t>(nPort);
}

void extractHostPortFromUrl(const std::string& sUrl, std::string& sHostOut, uint16_t& nPortOut, bool& fSecuredOut)
{
	sHostOut.clear();
	fSecuredOut = boost::algorithm::istarts_with(sUrl, "https://");
	nPortOut = fSecuredOut ? 443 : 80;

	auto nScheme = sUrl.find("://");
	size_t nStart = (nScheme != std::string::npos) ? (nScheme + 3) : 0;
	auto nEnd = sUrl.find_first_of("/?#", nStart);
	std::string sAuthority = (nEnd == std::string::npos) ? sUrl.substr(nStart) : sUrl.substr(nStart, nEnd - nStart);
	if (sAuthority.empty())
		return;

	auto nAt = sAuthority.rfind('@');
	if (nAt != std::string::npos)
		sAuthority = sAuthority.substr(nAt + 1);

	if (!sAuthority.empty() && sAuthority.front() == '[')
	{
		auto nClose = sAuthority.find(']');
		if (nClose != std::string::npos)
		{
			sHostOut = sAuthority.substr(1, nClose - 1);
			if (nClose + 1 < sAuthority.size() && sAuthority[nClose + 1] == ':')
				nPortOut = parsePortStrict(sAuthority.substr(nClose + 2), nPortOut);
			return;
		}
	}

	auto nColon = sAuthority.rfind(':');
	if (nColon != std::string::npos)
	{
		sHostOut = sAuthority.substr(0, nColon);
		nPortOut = parsePortStrict(sAuthority.substr(nColon + 1), nPortOut);
	}
	else
	{
		sHostOut = sAuthority;
	}
}

std::shared_ptr<ConnectionInfo> createConnectionInfo(
	uint64_t nInternalId,
	uint32_t nPid,
	IpProtocol eProtocol,
	Direction eDirection,
	const std::string& sLocalIp,
	uint16_t nLocalPort,
	const std::string& sRemoteIp,
	uint16_t nRemotePort)
{
	auto pInfo = std::make_shared<ConnectionInfo>();
	pInfo->eIpProtocol = eProtocol;
	pInfo->eDirection = eDirection;
	pInfo->eFamily = detectAddressFamily(sRemoteIp.empty() ? sLocalIp : sRemoteIp);
	pInfo->nPid = nPid;
	pInfo->nInternalId = nInternalId;
	pInfo->nTickTime = getTickCount();
	pInfo->local = { sLocalIp, nLocalPort };
	pInfo->remote = { sRemoteIp, nRemotePort };
	pInfo->sDisplayName = getDisplayString(*pInfo);
	pInfo->vConnection = convertConnectionInfo(*pInfo, ConnectionStatus::Success);
	return pInfo;
}

std::vector<std::filesystem::path> getFirewallBridgeCandidates(const std::wstring& sExplicitPath)
{
	std::vector<std::filesystem::path> result;

	if (!sExplicitPath.empty())
		result.emplace_back(sExplicitPath);

	// The bridge DLL can live next to edrsvc.exe, in the edrgui folder
	// (where the tray/Scanner/Quarantine UI keeps its copy) or one level up
	// in the install root. The old single hard-coded OpenEDR path missed the
	// shipped layout (<install>\OpenEDR\edrgui\owlyshield_ransom.dll), so the
	// firewall engine never started and the MITM toggle always failed with
	// "engine did not apply the change".
	std::error_code ec;
	wchar_t exePath[MAX_PATH] = {};
	const DWORD exeLen = ::GetModuleFileNameW(nullptr, exePath, MAX_PATH);
	if (exeLen > 0 && exeLen < MAX_PATH)
	{
		const auto exeDir = std::filesystem::path(exePath).parent_path();
		for (const auto& candidate : {
			exeDir / L"owlyshield_ransom.dll",
			exeDir / L"edrgui" / L"owlyshield_ransom.dll",
			exeDir / L"bin" / L"owlyshield_ransom.dll",
			exeDir.parent_path() / L"owlyshield_ransom.dll",
			exeDir.parent_path() / L"edrgui" / L"owlyshield_ransom.dll",
			exeDir.parent_path() / L"bin" / L"owlyshield_ransom.dll",
		})
		{
			if (!candidate.empty() && std::filesystem::exists(candidate, ec) && !ec)
				result.emplace_back(candidate);
		}
	}

	for (const auto* fallback : {
		LR"(C:\Program Files\HydraDragonAntivirus\OpenEDR\edrgui\owlyshield_ransom.dll)",
		LR"(C:\Program Files\HydraDragonAntivirus\OpenEDR\bin\owlyshield_ransom.dll)",
		LR"(C:\Program Files\HydraDragonAntivirus\OpenEDR\owlyshield_ransom.dll)",
	})
	{
		std::filesystem::path p(fallback);
		if (std::filesystem::exists(p, ec) && !ec)
			result.emplace_back(std::move(p));
	}

	return result;
}

std::string pathToUtf8(const std::filesystem::path& path)
{
	return std::string(string::convertWCharToUtf8(path.native()));
}

} // namespace

NetFilterWrapper::NetFilterWrapper()
{
}

NetFilterWrapper::~NetFilterWrapper()
{
	stop();
	unloadFirewallBridge();
}

void NetFilterWrapper::finalConstruct(Variant vConfig)
{
	CHECK_IN_SOURCE_LOCATION();
	m_pNetMonController = queryInterface<INetworkMonitorController>(vConfig.get("controller"));
	m_sPipeName = vConfig.get("pipeName", std::wstring(c_sDefaultPipeName));
	m_fEnableFirewallBridge = vConfig.get("enableFirewallBridge", true);
	m_sFirewallBridgeDllPath = vConfig.get("firewallBridgeDllPath", std::wstring());
}

bool NetFilterWrapper::loadFirewallBridge()
{
	if (m_hFirewallBridge != nullptr)
		return m_fnFirewallStart != nullptr && m_fnFirewallStop != nullptr;

	for (const auto& candidate : getFirewallBridgeCandidates(m_sFirewallBridgeDllPath))
	{
		std::error_code ec;
		if (!std::filesystem::exists(candidate, ec) || ec)
			continue;

		HMODULE hBridge = ::LoadLibraryW(candidate.c_str());
		if (hBridge == nullptr)
			continue;

		auto fnStart = reinterpret_cast<FnHydraDragonFirewallStart>(::GetProcAddress(hBridge, "HydraDragonFirewall_Start"));
		auto fnStop = reinterpret_cast<FnHydraDragonFirewallStop>(::GetProcAddress(hBridge, "HydraDragonFirewall_Stop"));
		auto fnIsRunning = reinterpret_cast<FnHydraDragonFirewallIsRunning>(::GetProcAddress(hBridge, "HydraDragonFirewall_IsRunning"));
		auto fnGetLastError = reinterpret_cast<FnHydraDragonFirewallGetLastErrorMessage>(
			::GetProcAddress(hBridge, "HydraDragonFirewall_GetLastErrorMessage"));
		if (fnStart == nullptr || fnStop == nullptr)
		{
			::FreeLibrary(hBridge);
			continue;
		}

		m_hFirewallBridge = hBridge;
		m_fnFirewallStart = fnStart;
		m_fnFirewallStop = fnStop;
		m_fnFirewallIsRunning = fnIsRunning;
		m_fnFirewallGetLastErrorMessage = fnGetLastError;

		LOGLVL(Detailed, "Loaded HydraDragonFirewall bridge from <" << pathToUtf8(candidate) << ">");
		return true;
	}

	return false;
}

void NetFilterWrapper::unloadFirewallBridge()
{
	if (m_hFirewallBridge != nullptr)
		::FreeLibrary(m_hFirewallBridge);

	m_hFirewallBridge = nullptr;
	m_fnFirewallStart = nullptr;
	m_fnFirewallStop = nullptr;
	m_fnFirewallIsRunning = nullptr;
	m_fnFirewallGetLastErrorMessage = nullptr;
}

std::string NetFilterWrapper::getFirewallBridgeError() const
{
	if (m_fnFirewallGetLastErrorMessage == nullptr)
		return {};

	std::array<char, 512> pBuffer = {};
	const auto nLength = m_fnFirewallGetLastErrorMessage(pBuffer.data(), pBuffer.size());
	if (nLength == 0)
		return {};

	return std::string(pBuffer.data());
}

void NetFilterWrapper::startFirewallBridge()
{
	if (!m_fEnableFirewallBridge)
		return;

	if (!loadFirewallBridge())
	{
		if (!m_sFirewallBridgeDllPath.empty())
			LOGWRN("Failed to load HydraDragonFirewall bridge from <" <<
				std::string(string::convertWCharToUtf8(m_sFirewallBridgeDllPath)) << ">");
		else
			LOGLVL(Detailed, "HydraDragonFirewall bridge dll was not found. Waiting for an external telemetry producer.");
		return;
	}

	if (m_fnFirewallIsRunning != nullptr && m_fnFirewallIsRunning() != 0)
	{
		LOGLVL(Detailed, "HydraDragonFirewall engine is already running");
		return;
	}

	if (m_fnFirewallStart() == 0)
	{
		const auto sError = getFirewallBridgeError();
		if (!sError.empty())
			LOGWRN("Failed to initialize HydraDragonFirewall engine: " << sError);
		else
			LOGWRN("Failed to initialize HydraDragonFirewall engine");
		return;
	}

	LOGLVL(Detailed, "HydraDragonFirewall engine initialized");
}

void NetFilterWrapper::stopFirewallBridge()
{
	if (m_fnFirewallStop == nullptr)
		return;

	if (m_fnFirewallStop() == 0)
	{
		const auto sError = getFirewallBridgeError();
		if (!sError.empty())
			LOGWRN("Failed to stop HydraDragonFirewall engine cleanly: " << sError);
		else
			LOGWRN("Failed to stop HydraDragonFirewall engine cleanly");
	}
}

void NetFilterWrapper::wakeListener() const
{
	// 1. Cancel pending I/O on the active server pipe handle if any
	HANDLE hPipe = m_hCurrentPipe.load(std::memory_order_acquire);
	if (hPipe != INVALID_HANDLE_VALUE)
	{
		::CancelIoEx(hPipe, nullptr);
	}

	// 2. Also cancel synchronous I/O on the listener thread directly
	if (m_pListenerThread.joinable())
	{
		::CancelSynchronousIo(const_cast<NetFilterWrapper*>(this)->m_pListenerThread.native_handle());
	}

	// 3. Connect to the pipe server to unblock ConnectNamedPipe if it is waiting
	for (int i = 0; i < 8; ++i)
	{
		auto hWake = ::CreateFileW(
			m_sPipeName.c_str(),
			GENERIC_WRITE,
			0,
			nullptr,
			OPEN_EXISTING,
			0,
			nullptr);
		if (hWake != INVALID_HANDLE_VALUE)
		{
			::CloseHandle(hWake);
			break;
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(25));
	}
}

void NetFilterWrapper::dispatchConnection(std::shared_ptr<ConnectionInfo> pInfo)
{
	if (!m_pNetMonController || !pInfo)
		return;

	m_pNetMonController->notifyNewConnectionInfo(pInfo);
}

void NetFilterWrapper::processNetEventLine(const std::string& sPayload)
{
	const auto nFirstSep = sPayload.find(':');
	if (nFirstSep == std::string::npos)
	{
		LOGWRN("Invalid HydraNetEvent NET_EVENT payload (missing PID delimiter) <" << sPayload << ">");
		return;
	}

	try
	{
		const auto nPid = static_cast<uint32_t>(std::stoul(sPayload.substr(0, nFirstSep)));
		auto sRest = sPayload.substr(nFirstSep + 1);
		boost::algorithm::trim(sRest);
		if (sRest.empty())
		{
			LOGWRN("Invalid HydraNetEvent NET_EVENT payload (empty endpoint) <" << sPayload << ">");
			return;
		}

		std::string sRemoteIp;
		uint16_t nRemotePort = 0;

		if (sRest.front() == '[')
		{
			// Bracketed IPv6: [2001:db8::1]:443 or [fe80::1%12]:80 or [::1]
			const auto nBracketClose = sRest.find(']');
			if (nBracketClose != std::string::npos)
			{
				sRemoteIp = sRest.substr(1, nBracketClose - 1);
				if (nBracketClose + 1 < sRest.size() && sRest[nBracketClose + 1] == ':')
				{
					const auto sPortCandidate = sRest.substr(nBracketClose + 2);
					if (!sPortCandidate.empty())
						nRemotePort = static_cast<uint16_t>(std::stoul(sPortCandidate));
				}
			}
			else
			{
				sRemoteIp = sRest;
			}
		}
		else
		{
			// Unbracketed IPv4 (8.8.8.8:443) or IPv6 (2001:db8::1:443)
			const auto nLastSep = sRest.rfind(':');
			if (nLastSep != std::string::npos)
			{
				const auto sPortCandidate = sRest.substr(nLastSep + 1);
				bool fIsNumericPort = !sPortCandidate.empty() &&
					std::all_of(sPortCandidate.begin(), sPortCandidate.end(), [](unsigned char c) { return ::isdigit(c); });

				if (fIsNumericPort)
				{
					try
					{
						const unsigned long ulPort = std::stoul(sPortCandidate);
						if (ulPort <= 65535)
						{
							nRemotePort = static_cast<uint16_t>(ulPort);
							sRemoteIp = sRest.substr(0, nLastSep);
						}
						else
						{
							sRemoteIp = sRest;
						}
					}
					catch (...)
					{
						sRemoteIp = sRest;
					}
				}
				else
				{
					sRemoteIp = sRest;
				}
			}
			else
			{
				sRemoteIp = sRest;
			}
		}

		// Strip surrounding brackets if any remain and trim whitespace
		boost::algorithm::trim(sRemoteIp);
		if (sRemoteIp.size() >= 2 && sRemoteIp.front() == '[' && sRemoteIp.back() == ']')
		{
			sRemoteIp = sRemoteIp.substr(1, sRemoteIp.size() - 2);
			boost::algorithm::trim(sRemoteIp);
		}

		const auto sLocalIp = detectAddressFamily(sRemoteIp) == AddressFamily::Inet6 ? "::" : "0.0.0.0";

		auto pInfo = createConnectionInfo(
			m_nConnectionId.fetch_add(1),
			nPid,
			IpProtocol::Unknown,
			Direction::Out,
			sLocalIp,
			0,
			sRemoteIp,
			nRemotePort);
		dispatchConnection(pInfo);
	}
	catch (const std::exception& ex)
	{
		LOGWRN("Failed to parse HydraNetEvent NET_EVENT payload <" << sPayload << ">: " << ex.what());
	}
}

void NetFilterWrapper::processFullPacketLine(const std::string& sPayload)
{
	// Forward the full raw line to Owlyshield via the in-process FFI channel
	// so it can run its own behavior rule matching on the packet.
	forwardRawTelemetryToOwlyshield(sPayload);

	try
	{
		const auto vPacket = variant::deserializeFromJson(sPayload);
		if (!vPacket.isDictionaryLike())
			return;

		const bool fOutbound = vPacket.get("outbound", true);
		const auto nPid = static_cast<uint32_t>(vPacket.get("process_id", 0));
		const auto eProtocol = convertProtocol(vPacket.get("protocol", Variant()));
		const auto sSrcIp = std::string(vPacket.get("src_ip", ""));
		const auto sDstIp = std::string(vPacket.get("dst_ip", ""));
		const auto nSrcPort = static_cast<uint16_t>(vPacket.get("src_port", 0));
		const auto nDstPort = static_cast<uint16_t>(vPacket.get("dst_port", 0));

		auto pInfo = createConnectionInfo(
			m_nConnectionId.fetch_add(1),
			nPid,
			eProtocol,
			fOutbound ? Direction::Out : Direction::In,
			fOutbound ? sSrcIp : sDstIp,
			fOutbound ? nSrcPort : nDstPort,
			fOutbound ? sDstIp : sSrcIp,
			fOutbound ? nDstPort : nSrcPort);
		dispatchConnection(pInfo);
	}
	catch (error::Exception& ex)
	{
		ex.log(SL, "Failed to parse FULL_PACKET telemetry from HydraDragonFirewall");
	}
	catch (const std::exception& ex)
	{
		LOGWRN("Failed to parse FULL_PACKET telemetry from HydraDragonFirewall: " << ex.what());
	}
}

void NetFilterWrapper::processHttpBodyLine(const std::string& sPayload)
{
	// Forward HTTP_BODY telemetry to Owlyshield via in-process FFI channel
	forwardRawTelemetryToOwlyshield("HTTP_BODY:" + sPayload);

	try
	{
		// Format: hash|method|url||hex_data
		const auto nDataSep = sPayload.find("||");
		if (nDataSep == std::string::npos)
		{
			LOGWRN("Invalid HydraNetEvent HTTP_BODY payload (missing data separator) <" << sPayload << ">");
			return;
		}

		const auto sMetadata = sPayload.substr(0, nDataSep);
		const auto sHexData = sPayload.substr(nDataSep + 2);

		std::vector<std::string> vParts;
		boost::split(vParts, sMetadata, boost::is_any_of("|"));

		if (vParts.size() < 3)
		{
			LOGWRN("Invalid HydraNetEvent HTTP_BODY metadata <" << sMetadata << ">");
			return;
		}

		const auto& sId = vParts[0];
		const auto& sMethod = vParts[1];
		const auto& sUrl = vParts[2];

		LOGLVL(Detailed, "HydraNetEvent - HTTP " << sMethod << " " << sUrl << " [ID:" << sId << "] Payload: " << sHexData.length() / 2 << " bytes");

		if (m_pNetMonController && !sUrl.empty())
		{
			std::string sRemoteHost;
			uint16_t nRemotePort = 80;
			bool fSecured = false;
			extractHostPortFromUrl(sUrl, sRemoteHost, nRemotePort, fSecured);
			const auto sLocalIp = detectAddressFamily(sRemoteHost) == AddressFamily::Inet6 ? "::" : "0.0.0.0";
			auto pInfo = createConnectionInfo(
				m_nConnectionId.fetch_add(1),
				0,
				IpProtocol::Tcp,
				Direction::Out,
				sLocalIp,
				0,
				sRemoteHost.empty() ? std::string("0.0.0.0") : sRemoteHost,
				nRemotePort);
			m_pNetMonController->notifyDataRequest(pInfo, AppProtocol::HTTP, sMethod, sUrl, fSecured);
		}
	}
	catch (const std::exception& ex)
	{
		LOGWRN("Failed to parse HTTP_BODY telemetry: " << ex.what());
	}
}

void NetFilterWrapper::processDnsReqLine(const std::string& sPayload)
{
	if (!m_pNetMonController)
		return;

	try
	{
		// Format: <pid>|<dst_ip>|<dst_port>|<domain>
		const auto n1 = sPayload.find('|');
		const auto n2 = (n1 != std::string::npos) ? sPayload.find('|', n1 + 1) : std::string::npos;
		const auto n3 = (n2 != std::string::npos) ? sPayload.find('|', n2 + 1) : std::string::npos;
		if (n1 == std::string::npos || n2 == std::string::npos || n3 == std::string::npos)
			return;

		uint32_t nPid = 0;
		if (!parseUint32Strict(sPayload.substr(0, n1), nPid))
			nPid = 0;

		auto sDstIp = sPayload.substr(n1 + 1, n2 - (n1 + 1));
		boost::algorithm::trim(sDstIp);
		const uint16_t nDstPort = parsePortStrict(sPayload.substr(n2 + 1, n3 - (n2 + 1)), 53);
		auto sDomain = sPayload.substr(n3 + 1);
		boost::algorithm::trim(sDomain);
		if (sDomain.empty())
			return;

		const auto sLocalIp = detectAddressFamily(sDstIp) == AddressFamily::Inet6 ? "::" : "0.0.0.0";
		auto pInfo = createConnectionInfo(
			m_nConnectionId.fetch_add(1),
			nPid,
			IpProtocol::Udp,
			Direction::Out,
			sLocalIp,
			0,
			sDstIp.empty() ? std::string("0.0.0.0") : sDstIp,
			nDstPort);
		m_pNetMonController->notifyDnsRequest(pInfo, sDomain);
	}
	catch (const std::exception& ex)
	{
		LOGWRN("Failed to parse DNS_REQ telemetry: " << ex.what());
	}
}

void NetFilterWrapper::processHttpReqLine(const std::string& sPayload)
{
	if (!m_pNetMonController)
		return;

	try
	{
		// Format: <pid>|<dst_ip>|<dst_port>|<secured_0_or_1>|<method>|<url>
		const auto n1 = sPayload.find('|');
		const auto n2 = (n1 != std::string::npos) ? sPayload.find('|', n1 + 1) : std::string::npos;
		const auto n3 = (n2 != std::string::npos) ? sPayload.find('|', n2 + 1) : std::string::npos;
		const auto n4 = (n3 != std::string::npos) ? sPayload.find('|', n3 + 1) : std::string::npos;
		const auto n5 = (n4 != std::string::npos) ? sPayload.find('|', n4 + 1) : std::string::npos;
		if (n1 == std::string::npos || n2 == std::string::npos || n3 == std::string::npos ||
			n4 == std::string::npos || n5 == std::string::npos)
			return;

		uint32_t nPid = 0;
		if (!parseUint32Strict(sPayload.substr(0, n1), nPid))
			nPid = 0;

		auto sDstIp = sPayload.substr(n1 + 1, n2 - (n1 + 1));
		boost::algorithm::trim(sDstIp);
		auto sSec = sPayload.substr(n3 + 1, n4 - (n3 + 1));
		boost::algorithm::trim(sSec);
		const bool fSecured = (sSec == "1" || boost::algorithm::iequals(sSec, "true"));
		const uint16_t nDstPort = parsePortStrict(sPayload.substr(n2 + 1, n3 - (n2 + 1)), fSecured ? 443 : 80);
		auto sMethod = sPayload.substr(n4 + 1, n5 - (n4 + 1));
		boost::algorithm::trim(sMethod);
		auto sUrl = sPayload.substr(n5 + 1);
		boost::algorithm::trim(sUrl);
		if (sUrl.empty())
			return;

		const auto sLocalIp = detectAddressFamily(sDstIp) == AddressFamily::Inet6 ? "::" : "0.0.0.0";
		auto pInfo = createConnectionInfo(
			m_nConnectionId.fetch_add(1),
			nPid,
			IpProtocol::Tcp,
			Direction::Out,
			sLocalIp,
			0,
			sDstIp.empty() ? std::string("0.0.0.0") : sDstIp,
			nDstPort);
		m_pNetMonController->notifyDataRequest(pInfo, AppProtocol::HTTP, sMethod, sUrl, fSecured);
	}
	catch (const std::exception& ex)
	{
		LOGWRN("Failed to parse HTTP_REQ telemetry: " << ex.what());
	}
}

void NetFilterWrapper::processDomainNameLine(const std::string& sPayload)
{
	if (!m_pNetMonController)
		return;

	try
	{
		auto sTrim = sPayload;
		boost::algorithm::trim(sTrim);
		if (sTrim.empty())
			return;

		if (sTrim.find('|') != std::string::npos)
		{
			processDnsReqLine(sTrim);
			return;
		}

		uint32_t nPid = 0;
		std::string sDomain = sTrim;
		const auto nColon = sTrim.find(':');
		if (nColon != std::string::npos && parseUint32Strict(sTrim.substr(0, nColon), nPid))
		{
			sDomain = sTrim.substr(nColon + 1);
			boost::algorithm::trim(sDomain);
		}
		if (sDomain.empty())
			return;

		auto pInfo = createConnectionInfo(
			m_nConnectionId.fetch_add(1),
			nPid,
			IpProtocol::Udp,
			Direction::Out,
			"0.0.0.0",
			0,
			"0.0.0.0",
			53);
		m_pNetMonController->notifyDnsRequest(pInfo, sDomain);
	}
	catch (const std::exception& ex)
	{
		LOGWRN("Failed to parse DOMAIN_NAME telemetry: " << ex.what());
	}
}

void NetFilterWrapper::processLine(const std::string& sLine)
{
	if (boost::algorithm::starts_with(sLine, "DNS_REQ:"))
	{
		processDnsReqLine(sLine.substr(std::strlen("DNS_REQ:")));
		return;
	}

	if (boost::algorithm::starts_with(sLine, "HTTP_REQ:"))
	{
		processHttpReqLine(sLine.substr(std::strlen("HTTP_REQ:")));
		return;
	}

	if (boost::algorithm::starts_with(sLine, "NET_EVENT:"))
	{
		forwardRawTelemetryToOwlyshield(sLine);
		processNetEventLine(sLine.substr(std::strlen("NET_EVENT:")));
		return;
	}

	if (boost::algorithm::starts_with(sLine, "FULL_PACKET:"))
	{
		processFullPacketLine(sLine.substr(std::strlen("FULL_PACKET:")));
		return;
	}

	if (boost::algorithm::starts_with(sLine, "HTTP_BODY:"))
	{
		processHttpBodyLine(sLine.substr(std::strlen("HTTP_BODY:")));
		return;
	}

	if (boost::algorithm::starts_with(sLine, "DOMAIN_NAME:"))
	{
		// Forward raw domain telemetry to Owlyshield AND notify OpenEDR DNS pipeline
		forwardRawTelemetryToOwlyshield(sLine);
		processDomainNameLine(sLine.substr(std::strlen("DOMAIN_NAME:")));
		return;
	}

	if (boost::algorithm::starts_with(sLine, "SSL_DATA:") ||
		boost::algorithm::starts_with(sLine, "TCP_DATA:"))
	{
		// Forward TLS/TCP telemetry to Owlyshield behavior engine
		forwardRawTelemetryToOwlyshield(sLine);
		return;
	}

	if (boost::algorithm::starts_with(sLine, "BLOCK_EXE:"))
	{
		// Forward firewall block events to Owlyshield behavior engine
		forwardRawTelemetryToOwlyshield(sLine);
		return;
	}

	// HIPS user decision from the GUI (edrgui). Forward the full line to
	// Owlyshield via the in-process FFI channel so the behavior engine can
	// resolve the pending HIPS prompt.
	if (boost::algorithm::starts_with(sLine, "HIPS_DECISION:"))
	{
		forwardRawTelemetryToOwlyshield(sLine);
		return;
	}

	LOGLVL(Detailed, "Ignoring unsupported HydraNetEvent message <" << (sLine.length() > 256 ? sLine.substr(0, 256) + "..." : sLine) << ">");
}

void NetFilterWrapper::listenLoop()
{
	bool fFirstInstance = true;

	while (!m_fStopRequested)
	{
		auto hPipe = ::CreateNamedPipeW(
			m_sPipeName.c_str(),
			PIPE_ACCESS_INBOUND,
			PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
			PIPE_UNLIMITED_INSTANCES,
			0,
			static_cast<DWORD>(c_nReadBufferSize),
			0,
			nullptr);

		if (hPipe == INVALID_HANDLE_VALUE)
		{
			LOGWRN("Failed to create HydraNetEvent pipe server <" << std::string(string::convertWCharToUtf8(m_sPipeName)) << ">");
			if (fFirstInstance)
			{
				std::lock_guard<std::mutex> lock(m_mutex);
				m_fPipeReady = true;
				m_cvReady.notify_all();
				fFirstInstance = false;
			}
			std::this_thread::sleep_for(std::chrono::milliseconds(250));
			continue;
		}

		m_hCurrentPipe.store(hPipe, std::memory_order_release);

		if (fFirstInstance)
		{
			{
				std::lock_guard<std::mutex> lock(m_mutex);
				m_fPipeReady = true;
			}
			m_cvReady.notify_all();
			fFirstInstance = false;
		}

		const BOOL fConnected = ::ConnectNamedPipe(hPipe, nullptr) ? TRUE : (::GetLastError() == ERROR_PIPE_CONNECTED);
		if (!fConnected || m_fStopRequested)
		{
			m_hCurrentPipe.store(INVALID_HANDLE_VALUE, std::memory_order_release);
			::CloseHandle(hPipe);
			if (!m_fStopRequested)
				std::this_thread::sleep_for(std::chrono::milliseconds(100));
			continue;
		}

		LOGLVL(Detailed, "HydraDragonFirewall connected to <" << std::string(string::convertWCharToUtf8(m_sPipeName)) << ">");

		std::string sCarry;
		char pBuffer[c_nReadBufferSize] = {};
		while (!m_fStopRequested)
		{
			DWORD nRead = 0;
			if (!::ReadFile(hPipe, pBuffer, static_cast<DWORD>(c_nReadBufferSize), &nRead, nullptr) || nRead == 0)
				break;

			sCarry.append(pBuffer, pBuffer + nRead);
			for (;;)
			{
				const auto nPos = sCarry.find('\n');
				if (nPos == std::string::npos)
					break;

				auto sLine = sCarry.substr(0, nPos);
				sCarry.erase(0, nPos + 1);
				boost::algorithm::trim(sLine);
				if (!sLine.empty())
					processLine(sLine);
			}
		}

		m_hCurrentPipe.store(INVALID_HANDLE_VALUE, std::memory_order_release);
		::DisconnectNamedPipe(hPipe);
		::CloseHandle(hPipe);
	}
}

void NetFilterWrapper::start()
{
	if (m_fStarted.exchange(true))
		return;

	m_fStopRequested = false;
	{
		std::lock_guard<std::mutex> lock(m_mutex);
		m_fPipeReady = false;
	}

	m_pListenerThread = std::thread([this]()
	{
		CMD_TRY
		{
			listenLoop();
		}
		CMD_PREPARE_CATCH
		catch (error::Exception& e)
		{
			e.log(SL, "HydraDragonFirewall telemetry loop failed");
		}
		catch (const std::exception& ex)
		{
			LOGWRN("HydraDragonFirewall telemetry loop failed: " << ex.what());
		}
	});

	// Wait for listener thread to open the named pipe before starting the firewall engine
	{
		std::unique_lock<std::mutex> lock(m_mutex);
		m_cvReady.wait_for(lock, std::chrono::seconds(5), [this] {
			return m_fPipeReady || m_fStopRequested.load();
		});
	}

	startFirewallBridge();
}

void NetFilterWrapper::stop()
{
	if (!m_fStarted.exchange(false))
		return;

	m_fStopRequested = true;
	stopFirewallBridge();
	wakeListener();
	if (m_pListenerThread.joinable())
		m_pListenerThread.join();

	{
		std::lock_guard<std::mutex> lock(m_mutex);
		m_fPipeReady = false;
	}
}

void NetFilterWrapper::shutdown()
{
	stop();
	m_pNetMonController.reset();
	unloadFirewallBridge();
}

} // namespace win
} // namespace netmon
} // namespace cmd
