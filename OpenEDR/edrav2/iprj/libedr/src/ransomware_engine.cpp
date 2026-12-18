//
// edrav2.libedr project
//
// Native C++ ransomware scoring, path-history, header/entropy mismatch,
// abnormal extension, ransom-note, parent-child propagation, and canary engine.
//
#include "pch.h"
#include "ransomware_engine.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#endif

namespace cmd {
namespace edr {

namespace {

constexpr uint64_t kOpCreate = 1ull << 0;
constexpr uint64_t kOpModify = 1ull << 1;
constexpr uint64_t kOpDelete = 1ull << 2;
constexpr uint64_t kOpRename = 1ull << 3;
constexpr uint64_t kOpOverwrite = 1ull << 4;
constexpr uint64_t kOpOpen = 1ull << 5;

constexpr std::array<const char*, 19> kSuspiciousNoteWords = {
	"crypt", "lock", "help", "save", "recover", "restore", "return",
	"read", "repair", "instruction", "attention", "files", "coin",
	"vault", "how", "pay", "please", "back", "worry"
};

constexpr std::array<const char*, 8> kSuspiciousNoteExts = {
	"txt", "hta", "rtf", "png", "jpg", "bmp", "htm", "html"
};

constexpr std::array<const char*, 11> kCanaryExtensions = {
	".txt", ".doc", ".docx", ".docm", ".dot",
	".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pptm"
};

constexpr std::array<const char*, 10> kIgnoredPathSubstrings = {
	"\\hydradragonbackups\\",
	"\\programdata\\hydradragon",
	"\\windows\\winsxs\\",
	"\\windows\\softwaredistribution\\",
	"\\windows\\system32\\config\\",
	"\\windows\\system32\\winevt\\",
	"\\ebwebview\\",
	"\\microsoft\\edge\\user data\\",
	"\\google\\chrome\\user data\\",
	"\\mozilla\\firefox\\profiles\\"
};

std::string toLowerAscii(std::string s)
{
	std::transform(s.begin(), s.end(), s.begin(),
		[](unsigned char c) { return static_cast<char>(std::tolower(c)); });
	return s;
}

bool startsWithCaseInsensitive(const std::string& s, const char* prefix)
{
	const size_t n = std::strlen(prefix);
	return s.size() >= n && s.compare(0, n, prefix) == 0;
}

uint64_t opBit(FileOp op)
{
	switch (op)
	{
		case FileOp::Create: return kOpCreate;
		case FileOp::Modify: return kOpModify;
		case FileOp::Delete: return kOpDelete;
		case FileOp::Rename: return kOpRename;
		case FileOp::Overwrite: return kOpOverwrite;
		case FileOp::Open: return kOpOpen;
		default: return 0;
	}
}

std::string opName(FileOp op)
{
	switch (op)
	{
		case FileOp::Create: return "create";
		case FileOp::Modify: return "modify";
		case FileOp::Delete: return "delete";
		case FileOp::Rename: return "rename";
		case FileOp::Overwrite: return "overwrite";
		case FileOp::Open: return "open";
		default: return "unknown";
	}
}

std::string collapseNoteSeparators(const std::string& name)
{
	std::string out;
	out.reserve(name.size());
	for (unsigned char ch : name)
	{
		if (ch == '_' || ch == '-' || ch == '[' || ch == ']' ||
			ch == '(' || ch == ')' || ch == ' ' || ch == '.')
			continue;
		out.push_back(static_cast<char>(std::tolower(ch)));
	}
	return out;
}

bool hasAbnormalExtensionCharacters(const std::string& ext)
{
	if (ext.empty())
		return false;
	for (unsigned char ch : ext)
	{
		if (!(std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.'))
			return true;
	}
	return false;
}

std::vector<std::string> splitByDot(const std::string& s)
{
	std::vector<std::string> parts;
	std::string cur;
	for (char ch : s)
	{
		if (ch == '.')
		{
			if (!cur.empty())
				parts.push_back(cur);
			cur.clear();
		}
		else
		{
			cur.push_back(ch);
		}
	}
	if (!cur.empty())
		parts.push_back(cur);
	return parts;
}

std::string buildCanaryPayload(const std::string& ext)
{
	// Realistic low-entropy content so encryption causes sharp entropy + header deltas.
	std::ostringstream oss;
	if (ext == ".txt")
	{
		oss << "Quarterly Financial Summary and Project Planning Notes\r\n"
			<< "Prepared for internal review. Do not modify or delete.\r\n";
		for (int i = 0; i < 40; ++i)
			oss << "Line " << i << ": revenue, budget, forecast, schedule, notes, summary.\r\n";
	}
	else if (ext == ".docx" || ext == ".docm" || ext == ".xlsx" || ext == ".xlsm" ||
		ext == ".pptx" || ext == ".pptm")
	{
		// Minimal valid PK ZIP signature header followed by readable low-entropy padding.
		const char pkHeader[] = { 'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x00, 0x00 };
		oss.write(pkHeader, sizeof(pkHeader));
		for (int i = 0; i < 60; ++i)
			oss << "Document content record for enterprise reporting and archive storage. ";
	}
	else
	{
		// OLE2 compound document header for legacy .doc/.dot/.xls/.ppt
		const unsigned char oleHeader[] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
		oss.write(reinterpret_cast<const char*>(oleHeader), sizeof(oleHeader));
		for (int i = 0; i < 60; ++i)
			oss << "Legacy office document summary record for internal business operations. ";
	}
	return oss.str();
}

std::string wideToUtf8(const std::wstring& ws)
{
#ifdef _WIN32
	if (ws.empty())
		return {};
	const int len = ::WideCharToMultiByte(CP_UTF8, 0, ws.data(),
		static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
	if (len <= 0)
		return {};
	std::string out(static_cast<size_t>(len), '\0');
	::WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
		out.data(), len, nullptr, nullptr);
	return out;
#else
	return std::string(ws.begin(), ws.end());
#endif
}

std::wstring utf8ToWide(const std::string& s)
{
#ifdef _WIN32
	if (s.empty())
		return {};
	const int len = ::MultiByteToWideChar(CP_UTF8, 0, s.data(),
		static_cast<int>(s.size()), nullptr, 0);
	if (len <= 0)
		return {};
	std::wstring out(static_cast<size_t>(len), L'\0');
	::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()),
		out.data(), len);
	return out;
#else
	return std::wstring(s.begin(), s.end());
#endif
}

} // namespace

// --- Normalization & helper functions ---

std::string removeAdsFromPath(const std::string& path)
{
	// Preserve drive letter colon (e.g. "c:\foo:Zone.Identifier" -> "c:\foo")
	size_t searchStart = 0;
	if (path.size() >= 2 && std::isalpha(static_cast<unsigned char>(path[0])) && path[1] == ':')
		searchStart = 2;
	const size_t colonPos = path.find(':', searchStart);
	if (colonPos == std::string::npos)
		return path;
	return path.substr(0, colonPos);
}

std::string normalizeFilePath(const std::string& rawPath)
{
	if (rawPath.empty())
		return {};
	std::string s = rawPath;
	std::replace(s.begin(), s.end(), '/', '\\');
	s = toLowerAscii(std::move(s));

	if (startsWithCaseInsensitive(s, "\\\\?\\unc\\"))
		s = "\\\\" + s.substr(8);
	else if (startsWithCaseInsensitive(s, "\\\\?\\") || startsWithCaseInsensitive(s, "\\??\\"))
		s = s.substr(4);
	else if (startsWithCaseInsensitive(s, "\\device\\mup\\"))
		s = "\\\\" + s.substr(12);

	return removeAdsFromPath(s);
}

std::string extractBaseName(const std::string& normalizedPath)
{
	const size_t slash = normalizedPath.find_last_of("\\/");
	return (slash == std::string::npos) ? normalizedPath : normalizedPath.substr(slash + 1);
}

std::string extractParentDir(const std::string& normalizedPath)
{
	const size_t slash = normalizedPath.find_last_of("\\/");
	return (slash == std::string::npos) ? std::string{} : normalizedPath.substr(0, slash);
}

std::string extractStemPath(const std::string& normalizedPath)
{
	const std::string base = extractBaseName(normalizedPath);
	const size_t dot = base.find('.');
	if (dot == std::string::npos || dot == 0)
		return normalizedPath;
	const std::string parent = extractParentDir(normalizedPath);
	return parent.empty() ? base.substr(0, dot) : (parent + "\\" + base.substr(0, dot));
}

std::string extractExtensionClean(const std::string& normalizedPath)
{
	const std::string clean = removeAdsFromPath(normalizedPath);
	const std::string base = extractBaseName(clean);
	const size_t dot = base.find_last_of('.');
	if (dot == std::string::npos || dot + 1 >= base.size())
		return {};
	return toLowerAscii(base.substr(dot + 1));
}

bool isOfficeLockFile(const std::string& path)
{
	const std::string norm = normalizeFilePath(path);
	const std::string base = extractBaseName(norm);
	return startsWithCaseInsensitive(base, "~$") || startsWithCaseInsensitive(base, ".~lock.");
}

bool isSmbOrUncPath(const std::string& path)
{
	const std::string lower = toLowerAscii(path);
	return startsWithCaseInsensitive(lower, "\\\\") ||
		startsWithCaseInsensitive(lower, "\\device\\mup\\") ||
		startsWithCaseInsensitive(lower, "\\device\\lanmanredirector\\");
}

bool isIgnoredRansomPath(const std::string& normalizedPath)
{
	if (normalizedPath.empty())
		return true;
	for (const char* sub : kIgnoredPathSubstrings)
	{
		if (normalizedPath.find(sub) != std::string::npos)
			return true;
	}
	return false;
}

double computeShannonEntropy(const std::uint8_t* data, size_t size)
{
	if (data == nullptr || size == 0)
		return 0.0;
	std::array<size_t, 256> counts{};
	for (size_t i = 0; i < size; ++i)
		counts[data[i]]++;
	const double invLen = 1.0 / static_cast<double>(size);
	double entropy = 0.0;
	for (size_t c : counts)
	{
		if (c == 0)
			continue;
		const double p = static_cast<double>(c) * invLen;
		entropy -= p * std::log2(p);
	}
	return std::clamp(entropy, 0.0, 8.0);
}

std::string bytesToLowerHex(const std::uint8_t* data, size_t size)
{
	static constexpr char kHex[] = "0123456789abcdef";
	std::string out;
	out.reserve(size * 2);
	for (size_t i = 0; i < size; ++i)
	{
		out.push_back(kHex[(data[i] >> 4) & 0x0F]);
		out.push_back(kHex[data[i] & 0x0F]);
	}
	return out;
}

std::string readFileHeaderHex(const std::wstring& path, size_t maxBytes)
{
	if (path.empty() || maxBytes == 0)
		return {};
	try
	{
		std::ifstream ifs(std::filesystem::path(path), std::ios::binary);
		if (!ifs.is_open())
			return {};
		std::vector<std::uint8_t> buf(maxBytes);
		ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(maxBytes));
		const auto nRead = static_cast<size_t>(ifs.gcount());
		if (nRead == 0)
			return {};
		return bytesToLowerHex(buf.data(), nRead);
	}
	catch (...)
	{
		return {};
	}
}

// --- RansomwareEngine implementation ---

RansomwareEngine::RansomwareEngine(ScoreConfig config)
	: m_config(std::move(config))
{
	initExtensionMap();
	initRansomwareExtensions();
}

RansomwareEngine& RansomwareEngine::instance()
{
	static RansomwareEngine s_engine;
	return s_engine;
}

RansomwareEngine& RansomwareEngine::diagnosticInstance()
{
	static RansomwareEngine s_diagEngine;
	return s_diagEngine;
}

void RansomwareEngine::setConfig(const ScoreConfig& config)
{
	std::scoped_lock lock(m_mtx);
	m_config = config;
}

ScoreConfig RansomwareEngine::config() const
{
	std::scoped_lock lock(m_mtx);
	return m_config;
}

void RansomwareEngine::setDiagnosticShadowEnabled(bool enabled)
{
	std::scoped_lock lock(m_mtx);
	m_diagnosticShadowEnabled = enabled;
}

bool RansomwareEngine::isDiagnosticShadowEnabled() const
{
	std::scoped_lock lock(m_mtx);
	return m_diagnosticShadowEnabled;
}

void RansomwareEngine::setIgnorePaths(const std::vector<std::string>& substrings)
{
	std::scoped_lock lock(m_mtx);
	m_customIgnorePaths.clear();
	for (const auto& s : substrings)
	{
		if (!s.empty())
			m_customIgnorePaths.push_back(toLowerAscii(s));
	}
}

void RansomwareEngine::addExtensionProfile(const std::string& ext, const ExtensionProfile& profile)
{
	if (ext.empty())
		return;
	ExtensionProfile normalized = profile;
	for (auto& m : normalized.magicHexPrefixes)
		m = toLowerAscii(std::move(m));
	std::scoped_lock lock(m_mtx);
	m_extensionMap[toLowerAscii(ext)] = std::move(normalized);
}

void RansomwareEngine::addRansomwareExtension(const std::string& ext)
{
	if (ext.empty())
		return;
	std::scoped_lock lock(m_mtx);
	m_ransomwareExtensions.insert(toLowerAscii(ext));
}

bool RansomwareEngine::loadConfigFromJson(const std::string& jsonText)
{
	if (jsonText.empty())
		return false;
	auto extractNumber = [&](const std::string& key, double fallback) -> double {
		const std::string needle = "\"" + key + "\"";
		size_t pos = jsonText.find(needle);
		if (pos == std::string::npos)
			return fallback;
		pos = jsonText.find(':', pos + needle.size());
		if (pos == std::string::npos)
			return fallback;
		++pos;
		while (pos < jsonText.size() && (jsonText[pos] == ' ' || jsonText[pos] == '\t' || jsonText[pos] == '\r' || jsonText[pos] == '\n'))
			++pos;
		try
		{
			size_t consumed = 0;
			const double v = std::stod(jsonText.substr(pos), &consumed);
			return (consumed > 0) ? v : fallback;
		}
		catch (...)
		{
			return fallback;
		}
	};
	auto extractBool = [&](const std::string& key, bool fallback) -> bool {
		const std::string needle = "\"" + key + "\"";
		size_t pos = jsonText.find(needle);
		if (pos == std::string::npos)
			return fallback;
		pos = jsonText.find(':', pos + needle.size());
		if (pos == std::string::npos)
			return fallback;
		const std::string tail = toLowerAscii(jsonText.substr(pos + 1, 16));
		if (tail.find("true") != std::string::npos)
			return true;
		if (tail.find("false") != std::string::npos)
			return false;
		return fallback;
	};
	auto extractStringArray = [&](const std::string& key) -> std::vector<std::string> {
		std::vector<std::string> out;
		const std::string needle = "\"" + key + "\"";
		size_t pos = jsonText.find(needle);
		if (pos == std::string::npos)
			return out;
		pos = jsonText.find('[', pos + needle.size());
		if (pos == std::string::npos)
			return out;
		const size_t end = jsonText.find(']', pos + 1);
		if (end == std::string::npos)
			return out;
		size_t cur = pos + 1;
		while (cur < end)
		{
			const size_t q1 = jsonText.find('"', cur);
			if (q1 == std::string::npos || q1 >= end)
				break;
			const size_t q2 = jsonText.find('"', q1 + 1);
			if (q2 == std::string::npos || q2 >= end)
				break;
			out.push_back(jsonText.substr(q1 + 1, q2 - q1 - 1));
			cur = q2 + 1;
		}
		return out;
	};

	ScoreConfig cfg = config();
	cfg.processEventThreshold = static_cast<size_t>(extractNumber("processEventThreshold", static_cast<double>(cfg.processEventThreshold)));
	cfg.processTrendFloor = static_cast<size_t>(extractNumber("processTrendFloor", static_cast<double>(cfg.processTrendFloor)));
	cfg.processAlertScoreThreshold = extractNumber("processAlertScoreThreshold", cfg.processAlertScoreThreshold);
	cfg.parentChildAlertScoreThreshold = extractNumber("parentChildAlertScoreThreshold", cfg.parentChildAlertScoreThreshold);
	cfg.headerMismatchThreshold = static_cast<size_t>(extractNumber("headerMismatchThreshold", static_cast<double>(cfg.headerMismatchThreshold)));
	cfg.ransomNoteMinCount = static_cast<size_t>(extractNumber("ransomNoteMinCount", static_cast<double>(cfg.ransomNoteMinCount)));
	cfg.entropyHighThreshold = extractNumber("entropyHighThreshold", cfg.entropyHighThreshold);
	cfg.entropyHigherThreshold = extractNumber("entropyHigherThreshold", cfg.entropyHigherThreshold);
	cfg.entropyHighestThreshold = extractNumber("entropyHighestThreshold", cfg.entropyHighestThreshold);
	cfg.scoreExtensionBlocklist = extractNumber("scoreExtensionBlocklist", cfg.scoreExtensionBlocklist);
	cfg.scoreCanaryHit = extractNumber("scoreCanaryHit", cfg.scoreCanaryHit);
	cfg.scoreRansomNoteTrend = extractNumber("scoreRansomNoteTrend", cfg.scoreRansomNoteTrend);
	setConfig(cfg);
	setDiagnosticShadowEnabled(extractBool("diagnosticShadowEnabled", isDiagnosticShadowEnabled()));

	const auto ignoreList = extractStringArray("ignorePaths");
	if (!ignoreList.empty())
		setIgnorePaths(ignoreList);
	for (const auto& ext : extractStringArray("ransomwareExtensions"))
		addRansomwareExtension(ext);
	return true;
}

bool RansomwareEngine::isVersionCompatible(const std::string& minVersion,
	const std::string& currentVersion)
{
	if (minVersion.empty())
		return true;
	auto parseParts = [](const std::string& ver) -> std::array<int, 3> {
		std::array<int, 3> parts{ 0, 0, 0 };
		size_t idx = 0;
		size_t start = 0;
		while (idx < 3 && start < ver.size())
		{
			size_t dot = ver.find('.', start);
			const std::string tok = (dot == std::string::npos) ? ver.substr(start) : ver.substr(start, dot - start);
			try { parts[idx] = std::stoi(tok); }
			catch (...) { parts[idx] = 0; }
			++idx;
			if (dot == std::string::npos)
				break;
			start = dot + 1;
		}
		return parts;
	};
	const auto cur = parseParts(currentVersion);
	const auto req = parseParts(minVersion);
	for (size_t i = 0; i < 3; ++i)
	{
		if (cur[i] != req[i])
			return cur[i] > req[i];
	}
	return true;
}

bool RansomwareEngine::loadConfigFromJsonVerified(const std::string& jsonText,
	const std::string& expectedSha256Hex)
{
	if (jsonText.empty())
		return false;

	// Optional integrity check against expected SHA-256 hex digest.
	if (!expectedSha256Hex.empty())
	{
		const std::string expectedLow = toLowerAscii(expectedSha256Hex);
#ifdef _WIN32
		crypt::sha256::Hasher hasher;
		hasher.update(jsonText.data(), jsonText.size());
		auto hashBuf = hasher.finalize();
		const std::string actualLow = bytesToLowerHex(hashBuf.byte, sizeof(hashBuf.byte));
		if (actualLow != expectedLow)
			return false;
#endif
	}

	// Enforce optional minEndpointVersion gate before applying settings.
	const std::string needle = "\"minEndpointVersion\"";
	const size_t pos = jsonText.find(needle);
	if (pos != std::string::npos)
	{
		const size_t colon = jsonText.find(':', pos + needle.size());
		const size_t q1 = (colon == std::string::npos) ? std::string::npos : jsonText.find('"', colon + 1);
		const size_t q2 = (q1 == std::string::npos) ? std::string::npos : jsonText.find('"', q1 + 1);
		if (q1 != std::string::npos && q2 != std::string::npos)
		{
			const std::string minVer = jsonText.substr(q1 + 1, q2 - q1 - 1);
			if (!isVersionCompatible(minVer))
				return false;
		}
	}

	return loadConfigFromJson(jsonText);
}

void RansomwareEngine::initExtensionMap()
{
	auto reg = [this](std::initializer_list<const char*> exts, const char* cat,
		bool lowEntropy, double maxEntropy, std::initializer_list<const char*> magics) {
		ExtensionProfile profile{ cat, lowEntropy, maxEntropy, {} };
		for (const char* m : magics)
			profile.magicHexPrefixes.emplace_back(toLowerAscii(m));
		for (const char* e : exts)
			m_extensionMap[toLowerAscii(e)] = profile;
	};

	// Plain-text / structured (low entropy expected)
	reg({ "txt", "log", "csv", "tsv", "md", "ini", "cfg", "conf", "json", "xml",
		"yaml", "yml", "html", "htm", "css", "js", "ts", "py", "c", "h", "cpp",
		"hpp", "cs", "java", "go", "rs", "sql", "ps1", "bat", "cmd", "sh" },
		"text", true, 6.2, {});
	reg({ "rtf" }, "document", true, 6.5, { "7b5c727466" });
	reg({ "pdf" }, "document", false, 7.9, { "25504446" });
	reg({ "doc", "dot", "xls", "xlt", "ppt", "pot", "pps", "msg" },
		"document", true, 7.2, { "d0cf11e0a1b11ae1" });
	reg({ "docx", "docm", "dotx", "xlsx", "xlsm", "xltx", "pptx", "pptm", "potx",
		"odt", "ods", "odp", "epub", "jar" },
		"document", false, 7.95, { "504b0304", "504b0506", "504b0708" });
	reg({ "bmp" }, "image", true, 6.8, { "424d" });
	reg({ "png" }, "image", false, 7.99, { "89504e470d0a1a0a" });
	reg({ "jpg", "jpeg" }, "image", false, 7.99, { "ffd8ff" });
	reg({ "gif" }, "image", false, 7.9, { "474946383761", "474946383961" });
	reg({ "tif", "tiff" }, "image", false, 7.95, { "49492a00", "4d4d002a" });
	reg({ "webp" }, "image", false, 7.99, { "52494646" });
	reg({ "psd" }, "image", false, 7.95, { "38425053" });
	reg({ "zip" }, "archive", false, 8.0, { "504b0304", "504b0506", "504b0708" });
	reg({ "rar" }, "archive", false, 8.0, { "526172211a07" });
	reg({ "7z" }, "archive", false, 8.0, { "377abcaf271c" });
	reg({ "gz", "tgz" }, "archive", false, 8.0, { "1f8b" });
	reg({ "bz2" }, "archive", false, 8.0, { "425a68" });
	reg({ "sqlite", "sqlite3", "db" }, "database", true, 7.2, { "53514c6974652066" });
	reg({ "mdb", "accdb" }, "database", true, 7.3, { "000100005374616e64617264" });
	reg({ "wav", "avi" }, "media", false, 7.95, { "52494646" });
	reg({ "mp3" }, "media", false, 7.99, { "494433", "fffb", "fff3", "fff2" });
	reg({ "flac" }, "media", false, 7.99, { "664c6143" });
	reg({ "mp4", "m4a", "mov" }, "media", false, 8.0, {});
	reg({ "mkv" }, "media", false, 8.0, { "1a45dfa3" });
	reg({ "exe", "dll", "sys", "scr", "ocx", "cpl", "drv" }, "executable", false, 7.8, { "4d5a" });
	reg({ "elf" }, "executable", false, 7.8, { "7f454c46" });
	reg({ "pst", "ost" }, "email", true, 7.4, { "2142444e" });
	reg({ "eml", "mbox", "ics", "vcf" }, "email", true, 6.2, {});
	reg({ "vmdk", "vdi", "vhd", "vhdx" }, "vm", true, 7.5, {});
	reg({ "dwg", "dxf", "psd", "ai", "eps", "svg", "blend", "fbx", "obj" }, "design", true, 7.2, {});
	reg({ "bak", "old", "dmp", "etl", "evtx", "reg", "kdbx" }, "backup_or_vault", true, 7.4, {});
	reg({ "tar", "xz", "lz4", "zst", "cab", "iso", "img", "dmg" }, "archive", false, 8.0, {});
	reg({ "wasm" }, "executable", false, 7.8, { "0061736d" });
	reg({ "class" }, "executable", false, 7.8, { "cafebabe" });
	reg({ "lnk" }, "shortcut", true, 6.5, { "4c00000001140200" });
	reg({ "one" }, "document", true, 7.2, { "e4525c7b8cd8a74d" });
}

void RansomwareEngine::initRansomwareExtensions()
{
	m_ransomwareExtensions = {
		"locked", "lock", "locky", "lockbit", "enc", "encrypted", "encrypt",
		"crypt", "crypted", "crypto", "cry", "wncry", "wcry", "wannacry",
		"ryuk", "ryk", "conti", "revil", "sodinokibi", "blackcat", "alphv",
		"akira", "hive", "play", "medusa", "babuk", "maze", "egregor",
		"clop", "dharma", "phobos", "stop", "djvu", "makop", "mallox",
		"ragnar", "bianlian", "blackbasta", "basta", "royal", "rhysida",
		"qilin", "inc", "hunters", "cerber", "zepto", "odin", "thor",
		"wnry", "gandcrab", "crab", "petya", "notpetya", "winball", "encryptedfile",
		"pays", "ransom", "pay", "darkbit", "cuba", "avaddon", "lorenz",
		"noescape", "cactus", "lynx", "ransomhub", "embargo", "fog", "cicada",
		"dragonforce", "mew", "trigona", "abyss", "monti", "money", "darkside",
		"blackmatter", "vice", "snatch", "mount", "pysa", "diavol", "zepplin",
		"karma", "avokado", "medusalocker", "suncrypt", "cryptolocker", "teslacrypt",
		"bitpaymer", "doppelpaymer", "netwalker", "nefarious", "ragnarok", "qlocker",
		"deadbolt", "esxiargs", "babuk2", "krypt", "zxcrypt", "lockedfile"
	};
}

const ExtensionProfile* RansomwareEngine::findExtensionProfile(const std::string& ext) const
{
	const auto it = m_extensionMap.find(toLowerAscii(ext));
	return (it == m_extensionMap.end()) ? nullptr : &it->second;
}

bool RansomwareEngine::isKnownRansomwareExtension(const std::string& ext) const
{
	return m_ransomwareExtensions.count(toLowerAscii(ext)) > 0;
}

ExtensionAnalysis RansomwareEngine::analyzeExtension(const std::string& normalizedPath) const
{
	ExtensionAnalysis res;
	const std::string base = extractBaseName(removeAdsFromPath(normalizedPath));
	const size_t firstDot = base.find('.');
	if (firstDot == std::string::npos || firstDot + 1 >= base.size())
		return res;

	res.fullExtension = toLowerAscii(base.substr(firstDot + 1));
	res.subExtensions = splitByDot(res.fullExtension);
	if (res.subExtensions.empty())
		return res;

	res.primaryExtension = res.subExtensions.back();
	res.hasMultipleExtensions = res.subExtensions.size() >= 2;
	res.isKnown = m_extensionMap.count(res.primaryExtension) > 0;
	res.isBlocklisted = isKnownRansomwareExtension(res.primaryExtension);
	res.isOverlong = res.primaryExtension.size() > 12;
	res.hasAbnormalChars = hasAbnormalExtensionCharacters(res.primaryExtension);

	for (size_t i = 0; i + 1 < res.subExtensions.size(); ++i)
	{
		const std::string& sub = res.subExtensions[i];
		if (m_extensionMap.count(sub) > 0)
			res.hasKnownSubExtension = true;
		else
			res.hasUnknownSubExtension = true;
	}
	return res;
}

bool RansomwareEngine::checkHeaderMismatch(const std::string& headerHex,
	const ExtensionProfile& profile) const
{
	if (headerHex.empty() || profile.magicHexPrefixes.empty())
		return false;
	const std::string lowerHex = toLowerAscii(headerHex);
	for (const std::string& magic : profile.magicHexPrefixes)
	{
		if (lowerHex.rfind(magic, 0) == 0)
			return false;
	}
	return true;
}

bool RansomwareEngine::isRansomNoteName(const std::string& fileName,
	const std::string& ext) const
{
	const std::string lowerExt = toLowerAscii(ext);
	const bool extMatch = std::find(kSuspiciousNoteExts.begin(),
		kSuspiciousNoteExts.end(), lowerExt) != kSuspiciousNoteExts.end();
	if (!extMatch)
		return false;

	const std::string collapsed = collapseNoteSeparators(fileName);
	size_t hits = 0;
	for (const char* word : kSuspiciousNoteWords)
	{
		if (collapsed.find(word) != std::string::npos)
			++hits;
	}
	return hits >= 2 ||
		collapsed.find("ransom") != std::string::npos ||
		collapsed.find("decrypt") != std::string::npos ||
		collapsed.find("readthis") != std::string::npos ||
		collapsed.find("readme") != std::string::npos;
}

// --- Canary management ---

void RansomwareEngine::registerCanaryPath(const std::string& path)
{
	const std::string norm = normalizeFilePath(path);
	if (norm.empty())
		return;
	std::scoped_lock lock(m_mtx);
	m_canaryPaths.insert(norm);
}

void RansomwareEngine::unregisterCanaryPath(const std::string& path)
{
	const std::string norm = normalizeFilePath(path);
	std::scoped_lock lock(m_mtx);
	m_canaryPaths.erase(norm);
}

bool RansomwareEngine::isCanaryPath(const std::string& path) const
{
	const std::string norm = normalizeFilePath(path);
	std::scoped_lock lock(m_mtx);
	return m_canaryPaths.count(norm) > 0;
}

size_t RansomwareEngine::deployCanaries(const std::vector<std::string>& userProfiles,
	const std::vector<std::string>& fixedDriveRoots)
{
	std::vector<std::string> targetDirs;
	for (const auto& profile : userProfiles)
	{
		if (profile.empty())
			continue;
		targetDirs.push_back(profile + "\\Documents\\aa_hd_canary");
		targetDirs.push_back(profile + "\\Desktop\\zz_hd_canary");
		targetDirs.push_back(profile + "\\Pictures\\aa_hd_canary");
	}
	for (const auto& root : fixedDriveRoots)
	{
		if (root.empty())
			continue;
		targetDirs.push_back(root + "\\aa_hd_canary");
		targetDirs.push_back(root + "\\zz_hd_canary");
	}

	size_t created = 0;
	for (const std::string& dir : targetDirs)
	{
		try
		{
			std::filesystem::path dirPath(utf8ToWide(dir));
			std::filesystem::create_directories(dirPath);
#ifdef _WIN32
			::SetFileAttributesW(dirPath.c_str(),
				FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
#endif
			for (const char* ext : kCanaryExtensions)
			{
				const std::string fullPath = dir + "\\enterprise_report" + ext;
				const std::wstring wsPath = utf8ToWide(fullPath);
				if (!std::filesystem::exists(std::filesystem::path(wsPath)))
				{
					std::ofstream ofs(std::filesystem::path(wsPath), std::ios::binary | std::ios::trunc);
					if (!ofs.is_open())
						continue;
					const std::string payload = buildCanaryPayload(ext);
					ofs.write(payload.data(), static_cast<std::streamsize>(payload.size()));
					ofs.close();
#ifdef _WIN32
					::SetFileAttributesW(wsPath.c_str(),
						FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
#endif
				}
				const std::string norm = normalizeFilePath(fullPath);
				std::scoped_lock lock(m_mtx);
				if (m_canaryPaths.insert(norm).second)
					m_deployedCanaryPaths.push_back(fullPath);
				++created;
			}
		}
		catch (...)
		{
		}
	}
	return created;
}

size_t RansomwareEngine::deployDefaultCanaries()
{
	std::vector<std::string> profiles;
	std::vector<std::string> fixedRoots;
#ifdef _WIN32
	std::error_code ec;
	std::filesystem::path usersRoot(L"C:\\Users");
	if (std::filesystem::exists(usersRoot, ec) && std::filesystem::is_directory(usersRoot, ec))
	{
		for (const auto& entry : std::filesystem::directory_iterator(usersRoot, ec))
		{
			if (!entry.is_directory(ec))
				continue;
			const std::string name = toLowerAscii(wideToUtf8(entry.path().filename().wstring()));
			if (name == "public" || name == "default" || name == "default user" || name == "all users")
				continue;
			profiles.push_back(wideToUtf8(entry.path().wstring()));
		}
	}
	const DWORD driveMask = ::GetLogicalDrives();
	for (int i = 0; i < 26; ++i)
	{
		if ((driveMask & (1u << i)) == 0)
			continue;
		std::wstring root;
		root.push_back(static_cast<wchar_t>(L'A' + i));
		root += L":\\";
		if (::GetDriveTypeW(root.c_str()) == DRIVE_FIXED)
		{
			std::string rootUtf8;
			rootUtf8.push_back(static_cast<char>('A' + i));
			rootUtf8 += ":";
			fixedRoots.push_back(rootUtf8);
		}
	}
#endif
	return deployCanaries(profiles, fixedRoots);
}

size_t RansomwareEngine::syncCanaryProfiles()
{
	{
		std::scoped_lock lock(m_mtx);
		std::vector<std::string> surviving;
		for (const auto& p : m_deployedCanaryPaths)
		{
			std::error_code ec;
			if (std::filesystem::exists(std::filesystem::path(utf8ToWide(p)), ec))
				surviving.push_back(p);
			else
				m_canaryPaths.erase(normalizeFilePath(p));
		}
		m_deployedCanaryPaths.swap(surviving);
	}
	return deployDefaultCanaries();
}

size_t RansomwareEngine::cleanupCanaries()
{
	std::vector<std::string> toRemove;
	std::unordered_set<std::wstring> dirs;
	{
		std::scoped_lock lock(m_mtx);
		toRemove.swap(m_deployedCanaryPaths);
		for (const auto& p : toRemove)
			m_canaryPaths.erase(normalizeFilePath(p));
	}

	size_t removed = 0;
	for (const std::string& p : toRemove)
	{
		try
		{
			std::filesystem::path fp(utf8ToWide(p));
			dirs.insert(fp.parent_path().wstring());
#ifdef _WIN32
			::SetFileAttributesW(fp.c_str(), FILE_ATTRIBUTE_NORMAL);
#endif
			if (std::filesystem::remove(fp))
				++removed;
		}
		catch (...)
		{
		}
	}
	for (const auto& d : dirs)
	{
		try
		{
			std::filesystem::path dp(d);
#ifdef _WIN32
			::SetFileAttributesW(dp.c_str(), FILE_ATTRIBUTE_NORMAL);
#endif
			std::error_code ec;
			std::filesystem::remove(dp, ec);
		}
		catch (...)
		{
		}
	}
	return removed;
}

std::vector<std::string> RansomwareEngine::deployedCanaryPaths() const
{
	std::scoped_lock lock(m_mtx);
	return m_deployedCanaryPaths;
}

void RansomwareEngine::registerParentChild(int64_t parentPid, int64_t childPid)
{
	if (parentPid <= 0 || childPid <= 0 || parentPid == childPid)
		return;
	std::scoped_lock lock(m_mtx);
	auto& parent = m_processes[parentPid];
	parent.pid = parentPid;
	if (parent.extendedEventLimit == 0)
		parent.extendedEventLimit = m_config.processEventThreshold;
	parent.childPids.insert(childPid);

	auto& child = m_processes[childPid];
	child.pid = childPid;
	if (child.extendedEventLimit == 0)
		child.extendedEventLimit = m_config.processEventThreshold;
	child.parentPid = parentPid;
}

// --- Scoring helpers ---

void RansomwareEngine::addScore(ProcessState& st, const std::string& reason, double delta)
{
	if (delta <= 0.0)
		return;
	st.ownScore += delta;
	st.scoreBreakdown[reason] += delta;
}

bool RansomwareEngine::isDuplicateEvent(ProcessState& st, const RansomwareFileEvent& ev,
	const std::string& normPath) const
{
	const std::string sig = std::to_string(static_cast<int>(ev.op)) + "|" + normPath + "|" + ev.previousPath;
	if (sig == st.lastDuplicateSig && ev.timestampMs > 0 &&
		ev.timestampMs >= st.lastDuplicateTickMs &&
		(ev.timestampMs - st.lastDuplicateTickMs) <= 200)
		return true;
	return false;
}

void RansomwareEngine::recordPathHistory(ProcessState& st, const RansomwareFileEvent& ev,
	const std::string& normPath, const std::string& ext,
	const std::string& prevNormPath, const std::string& prevExt,
	bool headerMismatch)
{
	const std::string stem = extractStemPath(normPath);
	auto& entry = st.pathHistory[normPath];
	const bool wasDeleted = (entry.opMask & kOpDelete) != 0;
	const bool wasCreated = (entry.opMask & kOpCreate) != 0;

	const ExtensionAnalysis extInfo = analyzeExtension(normPath);

	if (ev.op == FileOp::Create)
	{
		st.createCount++;
		st.createdStemSubstrings[stem].insert(normPath);
		const bool hasPrevDeletedSub = st.deletedStemSubstrings.count(stem) > 0 || wasDeleted;

		if (extInfo.hasKnownSubExtension && extInfo.isKnown)
		{
			addScore(st, hasPrevDeletedSub ? "CREATE_KNOWN_SUBEXT_KNOWN_PREV_DELETED"
				: "CREATE_KNOWN_SUBEXT_KNOWN",
				hasPrevDeletedSub ? m_config.scoreCreateKnownSubExtKnownPrevDel
				: m_config.scoreCreateKnownSubExtKnown);
		}
		else if (extInfo.hasKnownSubExtension && !extInfo.isKnown)
		{
			addScore(st, hasPrevDeletedSub ? "CREATE_UNKNOWN_SUBEXT_KNOWN_PREV_DELETED"
				: "CREATE_UNKNOWN_SUBEXT_KNOWN",
				hasPrevDeletedSub ? m_config.scoreCreateUnknownSubExtKnownPrevDel
				: m_config.scoreCreateUnknownSubExtKnown);
			if (ev.entropy >= m_config.entropyHighestThreshold)
				addScore(st, "CREATE_UNKNOWN_SUBEXT_ENTROPY_HIGHEST", m_config.scoreCreateUnknownSubExtEntropyHighest);
			else if (ev.entropy >= m_config.entropyHigherThreshold)
				addScore(st, "CREATE_UNKNOWN_SUBEXT_ENTROPY_HIGHER", m_config.scoreCreateUnknownSubExtEntropyHigher);
			else if (ev.entropy >= m_config.entropyHighThreshold)
				addScore(st, "CREATE_UNKNOWN_SUBEXT_ENTROPY_HIGH", m_config.scoreCreateUnknownSubExtEntropyHigh);
		}

		if (hasPrevDeletedSub)
		{
			if (headerMismatch && extInfo.isKnown)
				addScore(st, "CREATE_KNOWN_HEADER_MISMATCH_PREV_DELETED", m_config.scoreCreateKnownHeaderMismatchPrevDel);
			if (ev.entropy >= m_config.entropyHighestThreshold)
				addScore(st, "CREATE_PREV_DELETED_ENTROPY_HIGHEST", m_config.scoreCreatePrevDeletedSubstringEntropyHighest);
			else if (ev.entropy >= m_config.entropyHigherThreshold)
				addScore(st, "CREATE_PREV_DELETED_ENTROPY_HIGHER", m_config.scoreCreatePrevDeletedSubstringEntropyHigher);
			else if (ev.entropy >= m_config.entropyHighThreshold)
				addScore(st, "CREATE_PREV_DELETED_ENTROPY_HIGH", m_config.scoreCreatePrevDeletedSubstringEntropyHigh);
		}
	}
	else if (ev.op == FileOp::Delete)
	{
		st.deleteCount++;
		st.deletedStemSubstrings[stem].insert(normPath);
		const bool hasPrevCreatedSub = st.createdStemSubstrings.count(stem) > 0 || wasCreated;
		if (hasPrevCreatedSub)
		{
			addScore(st, "DELETE_PREV_CREATED_SUBSTRING", m_config.scoreDeletePrevCreatedSubstring);
			if (extInfo.isBlocklisted)
				addScore(st, "DELETE_EXT_BLOCKLIST_PREV_CREATED", m_config.scoreDeleteExtBlocklistPrevCreated);
			else if (!extInfo.isKnown && !ext.empty())
				addScore(st, "DELETE_PREV_CREATED_EXT_UNKNOWN", m_config.scoreDeletePrevCreatedSubstringExtUnknown);

			if (ev.entropy >= m_config.entropyHighestThreshold)
				addScore(st, "DELETE_PREV_CREATED_ENTROPY_HIGHEST", m_config.scoreDeletePrevCreatedSubstringEntropyHighest);
			else if (ev.entropy >= m_config.entropyHigherThreshold)
				addScore(st, "DELETE_PREV_CREATED_ENTROPY_HIGHER", m_config.scoreDeletePrevCreatedSubstringEntropyHigher);
			else if (ev.entropy >= m_config.entropyHighThreshold)
				addScore(st, "DELETE_PREV_CREATED_ENTROPY_HIGH", m_config.scoreDeletePrevCreatedSubstringEntropyHigh);

			const ExtensionProfile* prof = findExtensionProfile(ext);
			if (prof && prof->lowEntropy)
			{
				if (ev.entropy >= m_config.entropyHighestThreshold)
					addScore(st, "DELETE_LOW_ENTROPY_MISMATCH_HIGHEST", m_config.scoreDeleteLowEntropyMismatchEntropyHighest);
				else if (ev.entropy >= m_config.entropyHigherThreshold)
					addScore(st, "DELETE_LOW_ENTROPY_MISMATCH_HIGHER", m_config.scoreDeleteLowEntropyMismatchEntropyHigher);
				else if (ev.entropy >= m_config.entropyHighThreshold)
					addScore(st, "DELETE_LOW_ENTROPY_MISMATCH_HIGH", m_config.scoreDeleteLowEntropyMismatchEntropyHigh);
			}
		}
	}
	else if (ev.op == FileOp::Rename)
	{
		st.renameCount++;
		const bool prevKnown = !prevExt.empty() && m_extensionMap.count(prevExt) > 0;
		if (prevKnown && extInfo.isBlocklisted)
		{
			st.renameUnknownCount++;
			addScore(st, "RENAME_KNOWN_TO_BLOCKLIST", m_config.scoreRenameKnownToBlocklist);
		}
		else if (prevKnown && ext.empty())
		{
			st.renameUnknownCount++;
			addScore(st, "RENAME_KNOWN_TO_BLANK", m_config.scoreRenameKnownToBlank);
		}
		else if (prevKnown && !extInfo.isKnown)
		{
			st.renameUnknownCount++;
			addScore(st, extInfo.hasMultipleExtensions
				? "RENAME_KNOWN_TO_UNKNOWN_MULTIPLE" : "RENAME_KNOWN_TO_UNKNOWN",
				extInfo.hasMultipleExtensions
				? m_config.scoreRenameKnownToUnknownMultiple : m_config.scoreRenameKnownToUnknown);
		}
		if (!prevNormPath.empty())
		{
			entry.previousPath = prevNormPath;
			entry.previousExtension = prevExt;
			st.pathHistory[prevNormPath].opMask |= kOpRename;
		}
	}
	else if (ev.op == FileOp::Modify)
	{
		st.modifyCount++;
	}
	else if (ev.op == FileOp::Overwrite)
	{
		st.overwriteCount++;
	}
	else if (ev.op == FileOp::Open)
	{
		st.openCount++;
	}

	if (extInfo.isBlocklisted)
		addScore(st, "EXTENSION_BLOCKLIST", m_config.scoreExtensionBlocklist);
	if (extInfo.hasAbnormalChars)
		addScore(st, "ABNORMAL_EXTENSION_CHARACTERS", m_config.scoreAbnormalExtensionChars);

	entry.opMask |= opBit(ev.op);
	entry.lastOp = ev.op;
	entry.lastTimestampMs = ev.timestampMs;
	entry.lastEntropy = ev.entropy;
	entry.lastHeaderMismatch = headerMismatch;
}

void RansomwareEngine::updateEntropyAndHeader(ProcessState& st, const RansomwareFileEvent& ev,
	const std::string& ext, const ExtensionProfile* profile,
	const std::string& prevExt, const ExtensionProfile* prevProfile,
	bool& headerMismatchOut)
{
	headerMismatchOut = false;

	if (!ev.headerHex.empty())
	{
		if (profile && checkHeaderMismatch(ev.headerHex, *profile))
		{
			headerMismatchOut = true;
			const size_t before = st.headerMismatchExtensions.size();
			st.headerMismatchExtensions.insert(ext);
			if (st.headerMismatchExtensions.size() >= m_config.headerMismatchThreshold &&
				st.headerMismatchExtensions.size() != before)
			{
				addScore(st, "HEADER_MISMATCH_EXTENSIONS_THRESHOLD_MET",
					m_config.scoreHeaderMismatchThresholdMet);
			}
		}
		if (ev.op == FileOp::Rename && prevProfile && checkHeaderMismatch(ev.headerHex, *prevProfile))
		{
			const size_t before = st.prevHeaderMismatchExtensions.size();
			st.prevHeaderMismatchExtensions.insert(prevExt);
			if (st.prevHeaderMismatchExtensions.size() >= m_config.headerMismatchThreshold &&
				st.prevHeaderMismatchExtensions.size() != before)
			{
				addScore(st, "PREVIOUS_HEADER_MISMATCH_EXTENSIONS_THRESHOLD_MET",
					m_config.scorePrevHeaderMismatchThresholdMet);
			}
		}
	}

	if (ev.entropy < 0.0)
		return;

	const bool isEntropyHighest = ev.entropy >= m_config.entropyHighestThreshold;
	const bool isEntropyHigher = ev.entropy >= m_config.entropyHigherThreshold;
	const bool isMismatch = profile && profile->lowEntropy && ev.entropy > profile->expectedMaxEntropy;

	if (isMismatch)
	{
		st.entropyMismatchExtensions.insert(ext);
		if (ev.op == FileOp::Rename)
		{
			addScore(st, isEntropyHighest ? "RENAME_ENTROPY_MISMATCH_HIGHEST" : "RENAME_ENTROPY_MISMATCH_HIGHER",
				isEntropyHighest ? m_config.scoreRenameEntropyMismatchHighest : m_config.scoreRenameEntropyMismatchHigher);
		}
		else if (headerMismatchOut)
		{
			addScore(st, isEntropyHighest ? "ENTROPY_MISMATCH_HIGHEST_WITH_HEADER_MISMATCH"
				: "ENTROPY_MISMATCH_HIGHER_WITH_HEADER_MISMATCH",
				isEntropyHighest ? m_config.scoreEntropyMismatchHighestWithHeader
				: m_config.scoreEntropyMismatchHigherWithHeader);
		}
		else
		{
			addScore(st, isEntropyHighest ? "ENTROPY_MISMATCH_HIGHEST" : "ENTROPY_MISMATCH_HIGHER",
				isEntropyHighest ? m_config.scoreEntropyMismatchHighest : m_config.scoreEntropyMismatchHigher);
		}
	}
	else if (isEntropyHigher && (!profile || profile->lowEntropy))
	{
		addScore(st, "ENTROPY_HIGHER", m_config.scoreEntropyHigher);
	}
}

void RansomwareEngine::updateRansomNoteCheck(ProcessState& st, const RansomwareFileEvent& ev,
	const std::string& normPath, const std::string& ext)
{
	if (ev.op != FileOp::Create && ev.op != FileOp::Modify && ev.op != FileOp::Overwrite)
		return;
	const std::string base = extractBaseName(normPath);
	if (!isRansomNoteName(base, ext))
		return;

	const std::string dir = extractParentDir(normPath);
	st.ransomNoteDirsByName[base].insert(dir);
	const size_t cnt = ++st.ransomNoteCountsByName[base];
	if (cnt > st.topRansomNoteCount)
	{
		st.topRansomNoteCount = cnt;
		st.topRansomNoteName = base;
	}
	if (cnt >= m_config.ransomNoteMinCount &&
		st.ransomNoteDirsByName[base].size() >= 2)
	{
		const double bonus = m_config.scoreRansomNoteTrend;
		if (st.scoreBreakdown.find("RANSOM_NOTE_MULTI_DIR") == st.scoreBreakdown.end())
			addScore(st, "RANSOM_NOTE_MULTI_DIR", bonus);
	}
}

void RansomwareEngine::updateTrendAnalysis(ProcessState& st)
{
	if (st.eventCount < m_config.processTrendFloor)
		return;

	double trend = 0.0;
	if (st.renameCount > 0)
	{
		const double unknownRatio = static_cast<double>(st.renameUnknownCount) /
			static_cast<double>(st.renameCount);
		if (unknownRatio >= 0.5 && st.renameUnknownCount >= 5)
			trend += 10.0 * unknownRatio;
	}
	if (st.createCount > 0 && st.deleteCount > 0)
	{
		const double delCreateRatio = static_cast<double>(st.deleteCount) /
			static_cast<double>(st.createCount);
		if (delCreateRatio >= 0.5 && st.deleteCount >= 5)
			trend += 8.0 * std::min(delCreateRatio, 1.5);
	}
	if (st.headerMismatchExtensions.size() >= m_config.headerMismatchThreshold)
		trend += 5.0;
	if (st.entropyMismatchExtensions.size() >= 2)
		trend += 5.0;
	if (st.topRansomNoteCount >= m_config.ransomNoteMinCount)
		trend += 5.0;

	st.trendScore = trend;
}

bool RansomwareEngine::checkExtendEventThreshold(ProcessState& st) const
{
	return st.trendScore >= 5.0 || st.ownScore >= (m_config.processAlertScoreThreshold * 0.5);
}

double RansomwareEngine::computeAggregatedChildScore(const ProcessState& st,
	std::vector<ChildProcessAlertInfo>& childrenOut) const
{
	childrenOut.clear();
	double total = 0.0;
	for (int64_t childPid : st.childPids)
	{
		const auto it = m_processes.find(childPid);
		if (it == m_processes.end())
			continue;
		const double cScore = it->second.ownScore + it->second.trendScore;
		if (cScore > 0.0)
		{
			total += cScore;
			childrenOut.push_back({ childPid, cScore });
		}
	}
	std::sort(childrenOut.begin(), childrenOut.end(),
		[](const ChildProcessAlertInfo& a, const ChildProcessAlertInfo& b) {
			return a.score > b.score;
		});
	if (childrenOut.size() > m_config.maxChildProcesses)
		childrenOut.resize(m_config.maxChildProcesses);
	return total;
}

RansomwareAlert RansomwareEngine::buildAlert(const ProcessState& st, bool isCanary,
	bool isDiagnostic, const std::string& canaryPath,
	double childScore, const std::vector<ChildProcessAlertInfo>& children) const
{
	RansomwareAlert alert;
	alert.triggered = true;
	alert.canaryAlert = isCanary;
	alert.isDiagnostic = isDiagnostic;
	alert.pid = st.pid;
	alert.parentPid = st.parentPid;
	alert.ownScore = st.ownScore;
	alert.childScore = childScore;
	alert.trendScore = st.trendScore;
	alert.totalScore = st.ownScore + st.trendScore + childScore;
	alert.eventCount = st.eventCount;
	alert.headerMismatchExtCount = st.headerMismatchExtensions.size();
	alert.ransomNoteCount = st.topRansomNoteCount;
	alert.canaryPath = canaryPath;
	alert.ransomNoteFile = st.topRansomNoteName;
	alert.recommendedAction = isDiagnostic ? "alert_only" : "kill_and_rollback";
	alert.scoreBreakdown = st.scoreBreakdown;
	alert.childProcesses = children;
	alert.eventsSummary = {
		{ "create", st.createCount },
		{ "modify", st.modifyCount },
		{ "delete", st.deleteCount },
		{ "rename", st.renameCount },
		{ "overwrite", st.overwriteCount },
		{ "open", st.openCount }
	};
	return alert;
}

RansomwareAlert RansomwareEngine::evaluateFileEvent(const RansomwareFileEvent& ev)
{
	RansomwareAlert empty;
	if (ev.pid <= 0 || ev.filePath.empty())
		return empty;

	const std::string normPath = normalizeFilePath(ev.filePath);
	if (normPath.empty() || isIgnoredRansomPath(normPath) || isOfficeLockFile(normPath))
		return empty;

	const std::string prevNormPath = normalizeFilePath(ev.previousPath);
	const std::string ext = extractExtensionClean(normPath);
	const std::string prevExt = extractExtensionClean(prevNormPath);

	std::scoped_lock lock(m_mtx);
	for (const auto& custom : m_customIgnorePaths)
	{
		if (!custom.empty() && normPath.find(custom) != std::string::npos)
			return empty;
	}

	auto& st = m_processes[ev.pid];
	if (st.pid == 0)
		st.pid = ev.pid;
	if (st.extendedEventLimit == 0)
		st.extendedEventLimit = m_config.processEventThreshold;
	if (ev.parentPid > 0 && st.parentPid <= 0)
	{
		st.parentPid = ev.parentPid;
		auto& parent = m_processes[ev.parentPid];
		parent.pid = ev.parentPid;
		if (parent.extendedEventLimit == 0)
			parent.extendedEventLimit = m_config.processEventThreshold;
		parent.childPids.insert(ev.pid);
	}
	st.lastSeenMs = ev.timestampMs;
	if (st.parentPid > 0)
	{
		auto pit = m_processes.find(st.parentPid);
		if (pit != m_processes.end())
			pit->second.lastSeenMs = std::max(pit->second.lastSeenMs, ev.timestampMs);
	}

	if (st.stopActiveAnalysis)
		return empty;

	if (isDuplicateEvent(st, ev, normPath))
		return empty;
	st.lastDuplicateSig = std::to_string(static_cast<int>(ev.op)) + "|" + normPath + "|" + ev.previousPath;
	st.lastDuplicateTickMs = ev.timestampMs;

	++st.eventCount;

	// 1. Canary check (highest priority, immediate trigger)
	const bool hitCanary = (m_canaryPaths.count(normPath) > 0) ||
		(!prevNormPath.empty() && m_canaryPaths.count(prevNormPath) > 0);
	if (hitCanary && ev.op != FileOp::Open)
	{
		if (ev.op == FileOp::Create && m_totalCanaryCreateFileAlerts >= m_config.canaryCreateFileAlertCap)
			return empty;
		if (ev.op == FileOp::Create)
			++m_totalCanaryCreateFileAlerts;

		++st.canaryHits;
		addScore(st, "CANARY_FILE_TAMPER", m_config.scoreCanaryHit);
		st.alertEmitted = true;
		st.stopActiveAnalysis = true;
		std::vector<ChildProcessAlertInfo> children;
		const double childScore = computeAggregatedChildScore(st, children);
		return buildAlert(st, true, false,
			(m_canaryPaths.count(normPath) > 0) ? normPath : prevNormPath,
			childScore, children);
	}

	// 2. Header & entropy mismatch
	const ExtensionProfile* profile = findExtensionProfile(ext);
	const ExtensionProfile* prevProfile = findExtensionProfile(prevExt);
	bool headerMismatch = false;
	updateEntropyAndHeader(st, ev, ext, profile, prevExt, prevProfile, headerMismatch);

	// 3. Path history + abnormal extension scoring
	recordPathHistory(st, ev, normPath, ext, prevNormPath, prevExt, headerMismatch);

	// 4. Ransom note heuristic
	updateRansomNoteCheck(st, ev, normPath, ext);

	// 5. Trend analysis + threshold evaluation
	updateTrendAnalysis(st);

	std::vector<ChildProcessAlertInfo> children;
	const double childScore = computeAggregatedChildScore(st, children);
	const double totalScore = st.ownScore + st.trendScore + childScore;

	if (totalScore >= m_config.processAlertScoreThreshold)
	{
		st.alertEmitted = true;
		st.stopActiveAnalysis = true;
		return buildAlert(st, false, false, {}, childScore, children);
	}

	// 6. Parent propagation check
	if (st.parentPid > 0)
	{
		auto pit = m_processes.find(st.parentPid);
		if (pit != m_processes.end() && !pit->second.stopActiveAnalysis)
		{
			std::vector<ChildProcessAlertInfo> parentChildren;
			const double pChildScore = computeAggregatedChildScore(pit->second, parentChildren);
			if (pChildScore >= m_config.parentChildAlertScoreThreshold)
			{
				pit->second.alertEmitted = true;
				pit->second.stopActiveAnalysis = true;
				return buildAlert(pit->second, false, false, {}, pChildScore, parentChildren);
			}
		}
	}

	// 7. Diagnostic / event-window cap handling
	if (st.eventCount >= st.extendedEventLimit)
	{
		if (checkExtendEventThreshold(st) && st.extendedEventLimit < m_config.maxEventsPerProcess)
		{
			st.extendedEventLimit += m_config.processEventThreshold;
		}
		else if (st.diagnosticAlerts < m_config.diagnosticAlertCap && totalScore >= 1.0)
		{
			++st.diagnosticAlerts;
			return buildAlert(st, false, true, {}, childScore, children);
		}
	}

	if (m_processes.size() > m_config.maxTrackedProcesses)
		garbageCollect(ev.timestampMs);

	return empty;
}

void RansomwareEngine::removeProcessData(int64_t pid)
{
	std::scoped_lock lock(m_mtx);
	auto it = m_processes.find(pid);
	if (it == m_processes.end())
		return;
	if (it->second.parentPid > 0)
	{
		auto pit = m_processes.find(it->second.parentPid);
		if (pit != m_processes.end())
			pit->second.childPids.erase(pid);
	}
	m_processes.erase(it);
}

void RansomwareEngine::garbageCollect(uint64_t nowMs)
{
	std::scoped_lock lock(m_mtx);
	for (auto it = m_processes.begin(); it != m_processes.end(); )
	{
		const bool expired = (nowMs > 0 && it->second.lastSeenMs > 0 &&
			nowMs > it->second.lastSeenMs &&
			(nowMs - it->second.lastSeenMs) > m_config.processTtlMs);
		const bool orphanEmpty = (it->second.lastSeenMs == 0 &&
			it->second.eventCount == 0 &&
			it->second.childPids.empty());
		if (expired || orphanEmpty)
			it = m_processes.erase(it);
		else
			++it;
	}
}

void RansomwareEngine::reset()
{
	std::scoped_lock lock(m_mtx);
	m_processes.clear();
	m_canaryPaths.clear();
	m_deployedCanaryPaths.clear();
	m_totalCanaryCreateFileAlerts = 0;
}

size_t RansomwareEngine::trackedProcessCount() const
{
	std::scoped_lock lock(m_mtx);
	return m_processes.size();
}

} // namespace edr
} // namespace cmd
