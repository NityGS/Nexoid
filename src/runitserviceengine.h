#pragma once

#include <QHash>
#include <QString>
#include <QStringList>
#include <QVector>
#include <QtGlobal>

enum class RunitStartupState {
    Disabled = 0,
    Enabled = 1,
    EnabledDown = 2,
    BrokenSymlink = 3,
};

enum class RunitRunState {
    Unknown = 0,
    Running = 1,
    Down = 2,
    Finish = 3,
    Paused = 4,
    WantUp = 5,
    WantDown = 6,
};

enum class RunitAction {
    Start = 0,
    Stop = 1,
    Restart = 2,
    Reload = 3,
    Enable = 4,
    Disable = 5,
    SetDownFlag = 6,
    ClearDownFlag = 7,
    RemoveBrokenSymlink = 8,
};

enum class RunitIssueSeverity {
    Info = 0,
    Warning = 1,
    Critical = 2,
};

struct RunitServiceIssue {
    RunitIssueSeverity severity = RunitIssueSeverity::Warning;
    QString code;
    QString title;
    QString detail;
};

struct RunitSvStatusEntry {
    QString serviceName;
    RunitRunState state = RunitRunState::Unknown;
    qint64 pid = 0;
    qint64 uptimeSeconds = -1;
    bool hasLogStatus = false;
    RunitRunState logState = RunitRunState::Unknown;
    qint64 logPid = 0;
    qint64 logUptimeSeconds = -1;
    QString rawLine;
};

struct RunitServiceInfo {
    QString name;
    QString svPath;
    QString servicePath;
    QString symlinkTarget;

    bool isAlias = false;
    QString aliasTarget;
    bool isTemplateOrTty = false;

    bool hasRunScript = false;
    bool hasFinishScript = false;
    bool hasCheckScript = false;
    bool hasConfFile = false;
    bool hasLogService = false;
    bool hasDownFile = false;

    RunitStartupState startup = RunitStartupState::Disabled;
    RunitRunState runState = RunitRunState::Unknown;
    bool verifiedBySv = false;

    qint64 pid = 0;
    qint64 runsvPid = 0;
    qint64 uptimeSeconds = -1;
    qint64 memoryBytes = -1;

    bool hasLogStatus = false;
    RunitRunState logRunState = RunitRunState::Unknown;
    qint64 logPid = 0;
    qint64 logUptimeSeconds = -1;

    QString statusDetail;
    QString ownerPackage;
    QString execCommand;
    QString description;

    bool isProtected = false;
    QString protectionReason;
    QVector<RunitServiceIssue> issues;

    bool isEnabled() const
    {
        return startup == RunitStartupState::Enabled || startup == RunitStartupState::EnabledDown;
    }

    bool hasCriticalIssue() const
    {
        for (const RunitServiceIssue &i : issues) {
            if (i.severity == RunitIssueSeverity::Critical) {
                return true;
            }
        }
        return false;
    }

    bool hasWarningOrCriticalIssue() const
    {
        for (const RunitServiceIssue &i : issues) {
            if (i.severity == RunitIssueSeverity::Warning || i.severity == RunitIssueSeverity::Critical) {
                return true;
            }
        }
        return false;
    }
};

struct RunitActionResult {
    bool success = false;
    bool canceled = false;
    int exitCode = -1;
    QString summary;
    QString stdOut;
    QString stdErr;
    QHash<QString, RunitSvStatusEntry> refreshedStatuses;
};

struct RunitLogResult {
    bool success = false;
    bool permissionDenied = false;
    QString sourcePath;
    QStringList lines;
    QString error;
};

class RunitServiceEngine
{
public:
    explicit RunitServiceEngine(const QString &svDir = QStringLiteral("/etc/sv"),
                                const QString &serviceDir = QStringLiteral("/var/service"),
                                const QString &procDir = QStringLiteral("/proc"),
                                const QString &socklogDir = QStringLiteral("/var/log/socklog"));

    QString svDir() const { return m_svDir; }
    QString serviceDir() const { return m_serviceDir; }
    QString procDir() const { return m_procDir; }
    QString socklogDir() const { return m_socklogDir; }

    static bool isValidServiceName(const QString &name);
    static bool isValidServiceFile(const QString &relativeFile);

    static bool parseSvStatusLine(const QString &line, RunitSvStatusEntry *out);
    static QHash<QString, RunitSvStatusEntry> parseSvStatusOutput(const QString &output);
    static QHash<QString, QString> parseXbpsOwnerOutput(const QString &output);
    static QString extractExecSummary(const QString &runScript);
    static QString inferServiceDescription(const QString &name, const QString &execCommand);
    static QString detectSvlogdDirFromLogRun(const QString &logRunContent);

    static void evaluateDiagnostics(QVector<RunitServiceInfo> &services);
    static QVector<RunitServiceIssue> previewEnableConflicts(const QString &serviceName,
                                                             const QVector<RunitServiceInfo> &currentServices);

    static QString readServiceFile(const QString &svPath,
                                   const QString &relativeFile,
                                   int maxBytes = 64 * 1024);

    static QString formatUptime(qint64 seconds);
    static QString formatMemoryBytes(qint64 bytes);
    static QString actionDisplayName(RunitAction action);
    static QString runStateDisplayName(RunitRunState state);
    static QString startupStateDisplayName(RunitStartupState state);
    static QString buildCliPreview(RunitAction action,
                                   const QString &serviceName,
                                   const QString &svDir = QStringLiteral("/etc/sv"),
                                   const QString &serviceDir = QStringLiteral("/var/service"));

    QVector<RunitServiceInfo> scanServices(bool resolveXbpsOwners = true,
                                           const QHash<QString, RunitSvStatusEntry> &svCache = {}) const;

    RunitActionResult queryLiveSvStatus(const QStringList &serviceNames,
                                        const QString &sudoPassword = QString()) const;

    RunitActionResult executeAction(RunitAction action,
                                    const QString &serviceName,
                                    const QString &sudoPassword = QString(),
                                    const QStringList &refreshNames = {}) const;

    RunitLogResult readServiceLogs(const RunitServiceInfo &service,
                                   int maxLines = 250,
                                   const QString &sudoPassword = QString()) const;

private:
    struct ProcRunsvSnapshot {
        qint64 runsvPid = 0;
        qint64 childPid = 0;
        qint64 childUptimeSeconds = -1;
        qint64 childMemoryBytes = -1;
        qint64 logPid = 0;
    };

    QHash<QString, ProcRunsvSnapshot> scanProcRunsv() const;
    qint64 readPidMemoryBytes(qint64 pid) const;
    QHash<QString, QString> queryXbpsServiceOwners() const;

    QString m_svDir;
    QString m_serviceDir;
    QString m_procDir;
    QString m_socklogDir;
};
