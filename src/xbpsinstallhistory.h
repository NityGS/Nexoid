#pragma once

#include <QDateTime>
#include <QHash>
#include <QSet>
#include <QString>
#include <QStringList>

struct NexoidInstalledRecord {
    QString packageName;
    QString installedAtIso;
};

class XbpsInstallHistory
{
public:
    static QString defaultStoragePath();

    static QHash<QString, NexoidInstalledRecord> load(const QString &filePath = defaultStoragePath());

    static bool save(const QHash<QString, NexoidInstalledRecord> &records,
                     const QString &filePath = defaultStoragePath());

    static bool recordInstalled(QHash<QString, NexoidInstalledRecord> &records,
                                const QStringList &packageNames,
                                const QString &filePath = defaultStoragePath(),
                                const QDateTime &timestamp = QDateTime::currentDateTime());

    static bool removePackages(QHash<QString, NexoidInstalledRecord> &records,
                               const QStringList &packageNames,
                               const QString &filePath = defaultStoragePath());

    static bool pruneMissing(QHash<QString, NexoidInstalledRecord> &records,
                             const QSet<QString> &currentlyInstalled,
                             const QString &filePath = defaultStoragePath());

    static QString formatDisplayDate(const QString &isoTimestamp);
};
