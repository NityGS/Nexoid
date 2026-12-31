#pragma once

#include <QObject>
#include <QString>

class QLocalServer;

class SingleInstanceGuard : public QObject
{
    Q_OBJECT

public:
    explicit SingleInstanceGuard(const QString &serverName = defaultServerName(), QObject *parent = nullptr);
    ~SingleInstanceGuard() override;

    static QString defaultServerName();

    // Tries to become the primary instance. Returns true if acquired.
    // Returns false if another live instance is already running (and pings it
    // to bring its window to the front).
    bool tryAcquire();

    // Releases the local server so a relaunched instance (for example after an
    // in-app update) can acquire cleanly without racing with shutdown.
    void release();

    bool isPrimary() const;
    QString serverName() const;

signals:
    void activationRequested();

private:
    void handleIncomingConnection();

    QString m_serverName;
    QLocalServer *m_server = nullptr;
};
