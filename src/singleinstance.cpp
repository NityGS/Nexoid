#include "singleinstance.h"

#include <QCryptographicHash>
#include <QDir>
#include <QLocalServer>
#include <QLocalSocket>
#include <QStandardPaths>

#include <unistd.h>

namespace
{
bool notifyExistingInstance(const QString &serverName)
{
    QLocalSocket socket;
    socket.connectToServer(serverName, QIODevice::WriteOnly);
    if (!socket.waitForConnected(250)) {
        return false;
    }
    socket.write("ACTIVATE\n");
    socket.flush();
    socket.waitForBytesWritten(250);
    socket.disconnectFromServer();
    return true;
}
} // namespace

SingleInstanceGuard::SingleInstanceGuard(const QString &serverName, QObject *parent)
    : QObject(parent)
    , m_serverName(serverName.trimmed().isEmpty() ? defaultServerName() : serverName.trimmed())
{
}

SingleInstanceGuard::~SingleInstanceGuard()
{
    release();
}

QString SingleInstanceGuard::defaultServerName()
{
    // Scope per user + config location so normal desktop sessions allow only one
    // Nexoid instance while isolated test environments (custom XDG_CONFIG_HOME)
    // stay independent from a live desktop instance.
    const QString configBase = QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation);
    const QString uid = QString::number(static_cast<qulonglong>(::getuid()));
    const QByteArray digest = QCryptographicHash::hash(
                                  (uid + QLatin1Char('|') + QDir::cleanPath(configBase)).toUtf8(),
                                  QCryptographicHash::Sha256)
                                  .toHex()
                                  .left(16);
    return QStringLiteral("nexoid-instance-") + QString::fromLatin1(digest);
}

bool SingleInstanceGuard::tryAcquire()
{
    if (m_server && m_server->isListening()) {
        return true;
    }

    if (notifyExistingInstance(m_serverName)) {
        return false;
    }

    QLocalServer::removeServer(m_serverName);

    if (!m_server) {
        m_server = new QLocalServer(this);
        m_server->setSocketOptions(QLocalServer::UserAccessOption);
        connect(m_server, &QLocalServer::newConnection, this, &SingleInstanceGuard::handleIncomingConnection);
    }

    if (m_server->listen(m_serverName)) {
        return true;
    }

    // Another instance may have won the race between probe and listen.
    if (notifyExistingInstance(m_serverName)) {
        return false;
    }
    return false;
}

void SingleInstanceGuard::release()
{
    if (m_server && m_server->isListening()) {
        m_server->close();
        QLocalServer::removeServer(m_serverName);
    }
}

bool SingleInstanceGuard::isPrimary() const
{
    return m_server && m_server->isListening();
}

QString SingleInstanceGuard::serverName() const
{
    return m_serverName;
}

void SingleInstanceGuard::handleIncomingConnection()
{
    while (m_server && m_server->hasPendingConnections()) {
        QLocalSocket *client = m_server->nextPendingConnection();
        if (!client) {
            continue;
        }
        connect(client, &QLocalSocket::disconnected, client, &QObject::deleteLater);
        if (client->bytesAvailable() == 0) {
            client->waitForReadyRead(250);
        }
        client->readAll();
        client->disconnectFromServer();
        emit activationRequested();
    }
}
