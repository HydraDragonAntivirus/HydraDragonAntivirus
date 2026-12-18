//
// edrav2.libedr project
//
// Native C++ ransomware scoring, path-history, header/entropy mismatch,
// abnormal extension, ransom-note, parent-child propagation, and canary engine.
//
#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace cmd {
namespace edr {

enum class FileOp : std::uint8_t
{
	Unknown = 0,
	Create = 1,
	Modify = 2,
	Delete = 3,
	Rename = 4,
	Overwrite = 5,
	Open = 6
};

struct ExtensionProfile
{
	std::string category;
	bool lowEntropy = false;
	double expectedMaxEntropy = 7.95;
	std::vector<std::string> magicHexPrefixes;
};

struct ScoreConfig
{
	size_t processEventThreshold = 200;
	size_t processTrendFloor = 50;
	double processAlertScoreThreshold = 30.0;
	double parentChildAlertScoreThreshold = 100.0;
	size_t canaryCreateFileAlertCap = 5;
	size_t maxChildProcesses = 5;
	size_t diagnosticAlertCap = 10;
	size_t headerMismatchThreshold = 5;
	size_t ransomNoteMinCount = 3;
	size_t maxTrackedProcesses = 4096;
	size_t maxEventsPerProcess = 1000;
	uint64_t processTtlMs = 30ull * 60ull * 1000ull;

	double entropyAverageThreshold = 6.5;
	double entropyHighThreshold = 7.0;
	double entropyHigherThreshold = 7.5;
	double entropyHighestThreshold = 7.9;

	// Per-signal weights
	double scoreAbnormalExtensionChars = 0.1;
	double scoreExtensionBlocklist = 0.4;
	double scoreRenameKnownToBlank = 0.002;
	double scoreRenameKnownToUnknown = 0.0025;
	double scoreRenameKnownToUnknownMultiple = 0.005;
	double scoreRenameKnownToBlocklist = 0.4;
	double scoreCreateKnownSubExtKnown = 0.002;
	double scoreCreateKnownSubExtKnownPrevDel = 0.02;
	double scoreCreateUnknownSubExtKnown = 0.005;
	double scoreCreateUnknownSubExtKnownPrevDel = 0.03;
	double scoreCreateUnknownSubExtEntropyHigh = 0.15;
	double scoreCreateUnknownSubExtEntropyHigher = 0.2;
	double scoreCreateUnknownSubExtEntropyHighest = 0.5;
	double scoreCreatePrevDeletedSubstringEntropyHigh = 0.05;
	double scoreCreatePrevDeletedSubstringEntropyHigher = 0.15;
	double scoreCreatePrevDeletedSubstringEntropyHighest = 0.25;
	double scoreCreateKnownHeaderMismatchPrevDel = 1.0;
	double scoreDeletePrevCreatedSubstring = 0.1;
	double scoreDeletePrevCreatedSubstringExtUnknown = 0.1;
	double scoreDeletePrevCreatedSubstringEntropyHigh = 0.2;
	double scoreDeletePrevCreatedSubstringEntropyHigher = 0.3;
	double scoreDeletePrevCreatedSubstringEntropyHighest = 0.4;
	double scoreDeleteExtBlocklistPrevCreated = 0.75;
	double scoreDeleteLowEntropyMismatchEntropyHigh = 0.4;
	double scoreDeleteLowEntropyMismatchEntropyHigher = 0.5;
	double scoreDeleteLowEntropyMismatchEntropyHighest = 0.6;
	double scoreEntropyHigher = 0.05;
	double scoreEntropyMismatchHigher = 0.5;
	double scoreEntropyMismatchHighest = 0.75;
	double scoreEntropyMismatchHigherWithHeader = 0.5;
	double scoreEntropyMismatchHighestWithHeader = 1.0;
	double scoreRenameEntropyMismatchHigher = 0.3;
	double scoreRenameEntropyMismatchHighest = 0.4;
	double scoreHeaderMismatchThresholdMet = 0.3;
	double scorePrevHeaderMismatchThresholdMet = 0.2;
	double scoreRansomNoteTrend = 5.0;
	double scoreCanaryHit = 100.0;
};

struct RansomwareFileEvent
{
	int64_t pid = 0;
	int64_t parentPid = 0;
	uint64_t timestampMs = 0;
	FileOp op = FileOp::Unknown;
	std::string filePath;
	std::string previousPath;
	std::string headerHex;
	double entropy = -1.0; // negative => not provided
	bool isSmbPath = false;
};

struct ChildProcessAlertInfo
{
	int64_t pid = 0;
	double score = 0.0;
};

struct RansomwareAlert
{
	bool triggered = false;
	bool canaryAlert = false;
	bool isDiagnostic = false;
	int64_t pid = 0;
	int64_t parentPid = 0;
	double ownScore = 0.0;
	double childScore = 0.0;
	double trendScore = 0.0;
	double totalScore = 0.0;
	size_t eventCount = 0;
	size_t headerMismatchExtCount = 0;
	size_t ransomNoteCount = 0;
	std::string canaryPath;
	std::string ransomNoteFile;
	std::string recommendedAction = "kill_and_rollback";
	std::unordered_map<std::string, double> scoreBreakdown;
	std::vector<ChildProcessAlertInfo> childProcesses;
	std::unordered_map<std::string, size_t> eventsSummary;
};

struct ExtensionAnalysis
{
	std::string fullExtension;
	std::string primaryExtension;
	std::vector<std::string> subExtensions;
	bool isKnown = false;
	bool isBlocklisted = false;
	bool hasAbnormalChars = false;
	bool hasMultipleExtensions = false;
	bool isOverlong = false;
	bool hasKnownSubExtension = false;
	bool hasUnknownSubExtension = false;
};

// --- Utility / normalization helpers ---
std::string normalizeFilePath(const std::string& rawPath);
std::string removeAdsFromPath(const std::string& path);
std::string extractBaseName(const std::string& normalizedPath);
std::string extractParentDir(const std::string& normalizedPath);
std::string extractStemPath(const std::string& normalizedPath);
std::string extractExtensionClean(const std::string& normalizedPath);
bool isOfficeLockFile(const std::string& path);
bool isSmbOrUncPath(const std::string& path);
bool isIgnoredRansomPath(const std::string& normalizedPath);
double computeShannonEntropy(const std::uint8_t* data, size_t size);
std::string bytesToLowerHex(const std::uint8_t* data, size_t size);
std::string readFileHeaderHex(const std::wstring& path, size_t maxBytes = 32);

class RansomwareEngine
{
public:
	explicit RansomwareEngine(ScoreConfig config = ScoreConfig{});

	static RansomwareEngine& instance();
	static RansomwareEngine& diagnosticInstance();

	void setConfig(const ScoreConfig& config);
	ScoreConfig config() const;
	static constexpr const char* kEndpointVersion = "1.0.0";
	static bool isVersionCompatible(const std::string& minVersion,
		const std::string& currentVersion = kEndpointVersion);
	bool loadConfigFromJson(const std::string& jsonText);
	bool loadConfigFromJsonVerified(const std::string& jsonText,
		const std::string& expectedSha256Hex = "");
	void setDiagnosticShadowEnabled(bool enabled);
	bool isDiagnosticShadowEnabled() const;
	void setIgnorePaths(const std::vector<std::string>& substrings);
	void addExtensionProfile(const std::string& ext, const ExtensionProfile& profile);
	void addRansomwareExtension(const std::string& ext);

	// Extension database & heuristics
	const ExtensionProfile* findExtensionProfile(const std::string& ext) const;
	bool isKnownRansomwareExtension(const std::string& ext) const;
	ExtensionAnalysis analyzeExtension(const std::string& normalizedPath) const;
	bool checkHeaderMismatch(const std::string& headerHex, const ExtensionProfile& profile) const;
	bool isRansomNoteName(const std::string& fileName, const std::string& ext) const;

	// Canary management
	void registerCanaryPath(const std::string& path);
	void unregisterCanaryPath(const std::string& path);
	bool isCanaryPath(const std::string& path) const;
	size_t deployCanaries(const std::vector<std::string>& userProfiles,
		const std::vector<std::string>& fixedDriveRoots);
	size_t deployDefaultCanaries();
	size_t syncCanaryProfiles();
	size_t cleanupCanaries();
	std::vector<std::string> deployedCanaryPaths() const;

	// Process tree linkage
	void registerParentChild(int64_t parentPid, int64_t childPid);

	// Core event evaluation
	RansomwareAlert evaluateFileEvent(const RansomwareFileEvent& event);

	// Lifecycle / cleanup
	void removeProcessData(int64_t pid);
	void garbageCollect(uint64_t nowMs);
	void reset();
	size_t trackedProcessCount() const;

private:
	struct PathHistoryEntry
	{
		uint64_t opMask = 0;
		uint64_t lastTimestampMs = 0;
		FileOp lastOp = FileOp::Unknown;
		std::string previousPath;
		std::string previousExtension;
		double lastEntropy = -1.0;
		bool lastHeaderMismatch = false;
	};

	struct ProcessState
	{
		int64_t pid = 0;
		int64_t parentPid = 0;
		uint64_t lastSeenMs = 0;
		size_t eventCount = 0;
		size_t extendedEventLimit = 0;
		size_t createCount = 0;
		size_t deleteCount = 0;
		size_t renameCount = 0;
		size_t renameUnknownCount = 0;
		size_t modifyCount = 0;
		size_t overwriteCount = 0;
		size_t openCount = 0;
		size_t canaryHits = 0;
		size_t diagnosticAlerts = 0;
		bool alertEmitted = false;
		bool stopActiveAnalysis = false;
		double ownScore = 0.0;
		double trendScore = 0.0;
		double lastChildScore = 0.0;
		std::unordered_map<std::string, double> scoreBreakdown;
		std::unordered_map<std::string, PathHistoryEntry> pathHistory;
		std::unordered_map<std::string, std::unordered_set<std::string>> deletedStemSubstrings;
		std::unordered_map<std::string, std::unordered_set<std::string>> createdStemSubstrings;
		std::unordered_set<std::string> headerMismatchExtensions;
		std::unordered_set<std::string> prevHeaderMismatchExtensions;
		std::unordered_set<std::string> entropyMismatchExtensions;
		std::unordered_map<std::string, std::unordered_set<std::string>> ransomNoteDirsByName;
		std::unordered_map<std::string, size_t> ransomNoteCountsByName;
		std::unordered_set<int64_t> childPids;
		std::string lastDuplicateSig;
		uint64_t lastDuplicateTickMs = 0;
		std::string topRansomNoteName;
		size_t topRansomNoteCount = 0;
	};

	void initExtensionMap();
	void initRansomwareExtensions();
	void addScore(ProcessState& st, const std::string& reason, double delta);
	bool isDuplicateEvent(ProcessState& st, const RansomwareFileEvent& ev,
		const std::string& normPath) const;
	void recordPathHistory(ProcessState& st, const RansomwareFileEvent& ev,
		const std::string& normPath, const std::string& ext,
		const std::string& prevNormPath, const std::string& prevExt,
		bool headerMismatch);
	void updateEntropyAndHeader(ProcessState& st, const RansomwareFileEvent& ev,
		const std::string& ext, const ExtensionProfile* profile,
		const std::string& prevExt, const ExtensionProfile* prevProfile,
		bool& headerMismatchOut);
	void updateRansomNoteCheck(ProcessState& st, const RansomwareFileEvent& ev,
		const std::string& normPath, const std::string& ext);
	void updateTrendAnalysis(ProcessState& st);
	bool checkExtendEventThreshold(ProcessState& st) const;
	double computeAggregatedChildScore(const ProcessState& st,
		std::vector<ChildProcessAlertInfo>& childrenOut) const;
	RansomwareAlert buildAlert(const ProcessState& st, bool isCanary,
		bool isDiagnostic, const std::string& canaryPath,
		double childScore, const std::vector<ChildProcessAlertInfo>& children) const;

	mutable std::mutex m_mtx;
	ScoreConfig m_config;
	bool m_diagnosticShadowEnabled = false;
	std::vector<std::string> m_customIgnorePaths;
	std::unordered_map<std::string, ExtensionProfile> m_extensionMap;
	std::unordered_set<std::string> m_ransomwareExtensions;
	std::unordered_set<std::string> m_canaryPaths;
	std::vector<std::string> m_deployedCanaryPaths;
	size_t m_totalCanaryCreateFileAlerts = 0;
	std::unordered_map<int64_t, ProcessState> m_processes;
};

} // namespace edr
} // namespace cmd
