#pragma once

#include "maintenancedb.h"

#include <QHash>
#include <QPair>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVector>

#include <atomic>
#include <functional>
#include <memory>

enum class MaintenanceMode {
    Check = 0,
    Clean,
    Full,
    Logs,
    Gpu,
    QuickUpdate,
};

struct InstalledKernelInfo {
    QString kver;
    QString xbpsPackage;
    bool isRunning = false;
    QString program;
    QStringList args;
    QString commandDisplay;
};

enum class MaintenanceLevel {
    Ok = 0,
    Info,
    Warn,
    Crit,
    Excluded,
};

enum class MaintenanceLogLevel {
    Info = 0,
    Success = 1,
    Warning = 2,
    Error = 3,
    Detail = 4,
};

struct MaintenanceOptions {
    MaintenanceMode mode = MaintenanceMode::Check;
    bool deep = false;
    bool dryRun = false;
    bool assumeYes = false;
    bool noSudo = false;
    bool showExcluded = false;
    bool verbose = false;
    QString sudoPassword;
};

struct MaintenanceResultEntry {
    QString section;
    MaintenanceLevel level = MaintenanceLevel::Info;
    QString text;
    QString rawText;
    ExclusionScope exclusionScope = ExclusionScope::Check;
    QString matchedExclusionId;
    bool excludable = false;
};

struct MaintenanceSuppressedFinding {
    QString section;
    MaintenanceLevel originalLevel = MaintenanceLevel::Warn;
    QString text;
    QString rawText;
    ExclusionScope scope = ExclusionScope::Log;
    QString exclusionId;
};

struct MaintenanceProgressCounts {
    int okCount = 0;
    int warnCount = 0;
    int critCount = 0;
    int excludedCheckCount = 0;
    int excludedLogCount = 0;
    int excludedXbpsCount = 0;
    bool hasFreed = false;
    bool dryRunFreed = false;
    qint64 freedBytes = 0;
};

struct MaintenanceSummary {
    bool completed = false;
    bool canceled = false;
    QString statusKey;
    int okCount = 0;
    int warnCount = 0;
    int critCount = 0;
    int excludedCheckCount = 0;
    int excludedLogCount = 0;
    int excludedXbpsCount = 0;
    bool hasFreed = false;
    bool dryRunFreed = false;
    qint64 freedBytes = 0;
    QHash<QString, int> exclusionHits;
    QHash<QString, QString> exclusionSamples;
    QHash<QString, QStringList> exclusionSampleLists;
    QVector<MaintenanceSuppressedFinding> suppressedFindings;
    MaintenanceHostProfile detectedProfile;

    int totalExcludedCount() const
    {
        return excludedCheckCount + excludedLogCount + excludedXbpsCount;
    }

    MaintenanceProgressCounts progressCounts() const
    {
        MaintenanceProgressCounts c;
        c.okCount = okCount;
        c.warnCount = warnCount;
        c.critCount = critCount;
        c.excludedCheckCount = excludedCheckCount;
        c.excludedLogCount = excludedLogCount;
        c.excludedXbpsCount = excludedXbpsCount;
        c.hasFreed = hasFreed;
        c.dryRunFreed = dryRunFreed;
        c.freedBytes = freedBytes;
        return c;
    }
};

struct MaintenanceSectionDelta {
    QString sectionTitle;
    int okCount = 0;
    int warnCount = 0;
    int critCount = 0;
    int excludedCheckCount = 0;
    int excludedLogCount = 0;
    int excludedXbpsCount = 0;
    QHash<QString, int> exclusionHits;
};

struct MaintenanceCallbacks {
    std::function<void(const QString &title)> onSection;
    std::function<void(const QString &title)> onReplaceSection;
    std::function<void(const MaintenanceResultEntry &entry)> onEntry;
    std::function<void(const QString &text,
                       const QString &rawText,
                       ExclusionScope scope,
                       bool excludable,
                       const QString &matchedExclusionId)>
        onDetail;
    std::function<void(MaintenanceLogLevel level, const QString &line)> onConsoleLog;
    std::function<bool(const QString &question, bool defaultYes)> onConfirm;
    std::function<QVector<InstalledKernelInfo>(const QVector<InstalledKernelInfo> &available)> onSelectKernels;
    std::function<void(const MaintenanceProgressCounts &partial)> onProgressSummary;
    std::shared_ptr<std::atomic_bool> cancelFlag;
};

class MaintenanceEngine
{
public:
    static MaintenanceSummary run(const MaintenanceOptions &options,
                                  const MaintenanceDatabase &db,
                                  const MaintenanceCallbacks &callbacks);

    static QVector<InstalledKernelInfo> detectInstalledKernels();
    static QVector<InstalledKernelInfo> detectInstalledKernelsFromData(
        const QString &runningKver,
        const QStringList &moduleDirEntries,
        const QStringList &bootVmlinuzFiles,
        const QString &xbpsQueryListOutput,
        bool hasXbpsReconfigure,
        bool hasDracut);
    static QStringList parseUnconfiguredXbpsPackages(const QString &xbpsQueryListOutput);

    static QString modeKey(MaintenanceMode mode);
    static bool modeSupportsDeep(MaintenanceMode mode);
    static bool modeSupportsDryRunAndYes(MaintenanceMode mode);
    static bool modeSupportsShowExcluded(MaintenanceMode mode);
    static bool modeBenefitsFromSudo(MaintenanceMode mode, bool dryRun);

    // Pure / testable helpers
    static QString formatBytes(qint64 bytes);
    static bool isErrorLogLine(const QString &normLine);
    static bool isWarnLogLine(const QString &normLine);
    static QString detectRootFsType(const QString &procMountsContent);
    static MaintenanceHostProfile probeHostProfile();
    static QPair<qint64, int> removePathContents(const QString &dirPath, int minAgeDays, bool dryRun);
    static qint64 directorySize(const QString &path);
    static void rollbackSectionDelta(MaintenanceSummary &summary, const MaintenanceSectionDelta &delta);

    struct ExcludedLogItem {
        QString source;
        QString normLine;
        QString exclusionId;
        MaintenanceLevel originalLevel = MaintenanceLevel::Warn;
        int count = 0;
    };

    static void classifyXbpsPkgdbOutput(const QStringList &lines,
                                        const MaintenanceDatabase &db,
                                        QStringList *realIssuesOut,
                                        QStringList *excludedLinesOut,
                                        QSet<QString> *excludedPkgsOut,
                                        QHash<QString, int> *hitsOut,
                                        QHash<QString, QString> *samplesOut,
                                        QStringList *excludedIdsOut = nullptr);

    static void analyzeLogBatch(const QString &source,
                                const QStringList &lines,
                                const QString &forceLevel,
                                const MaintenanceDatabase &db,
                                QHash<QString, QPair<QString, int>> &realErrs,
                                QStringList &realErrOrder,
                                QHash<QString, QPair<QString, int>> &realWarns,
                                QStringList &realWarnOrder,
                                int &suppressedTotal,
                                QHash<QString, int> &hitsById,
                                QHash<QString, QString> &samplesById,
                                QVector<ExcludedLogItem> *excludedItemsOut = nullptr);

    static QStringList parseXbpsStreamLine(const QString &line,
                                           QSet<QString> &seenDownloads,
                                           QSet<QString> &seenPlanned,
                                           QStringList &plannedPkgs,
                                           bool verbose);

    static QStringList parseFlatpakStreamLine(const QString &line,
                                              QHash<QString, QPair<QString, QString>> &opsMap,
                                              QSet<QString> &emittedPlan,
                                              QSet<QString> &emittedProgress,
                                              QSet<QString> &emittedDone,
                                              bool verbose);
};
