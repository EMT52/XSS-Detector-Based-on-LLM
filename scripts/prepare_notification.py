"""Show a silent Windows toast after a successful preparation run."""
import base64
from contextlib import ExitStack
import errno
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile


SOCKET_ENV = 'XSS_PREPARE_NOTIFICATION_SOCKET'
COMPLETE = b'complete'
TOAST_SCRIPT = r'''
$ErrorActionPreference = 'Stop'
$app = Get-StartApps | Where-Object AppID -Like '*\WindowsPowerShell\v1.0\powershell.exe' |
    Select-Object -First 1
if (-not $app) { throw 'Windows PowerShell Start menu entry is missing.' }

[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime] > $null
[Windows.UI.Notifications.ToastNotification, Windows.UI.Notifications, ContentType=WindowsRuntime] > $null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType=WindowsRuntime] > $null
$xml = [Windows.Data.Xml.Dom.XmlDocument]::new()
$xml.LoadXml(@'
<toast>
  <visual><binding template="ToastGeneric">
    <text>Prepare 已完成</text>
    <text>PUT 提取、校验和部署均已完成。</text>
  </binding></visual>
  <audio silent="true"/>
</toast>
'@)
$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app.AppID)
$notifier.Show([Windows.UI.Notifications.ToastNotification]::new($xml))
'''


def show_windows_notification():
    powershell = shutil.which('powershell.exe')
    if not powershell:
        return

    encoded = base64.b64encode(TOAST_SCRIPT.encode('utf-16le')).decode('ascii')
    command = [powershell, '-NoLogo', '-NoProfile', '-NonInteractive',
               '-OutputFormat', 'Text', '-EncodedCommand', encoded]
    options = {'check': True, 'timeout': 10, 'stdout': subprocess.DEVNULL, 'stderr': subprocess.DEVNULL}
    try:
        try:
            subprocess.run(command, **options)
        except OSError as exc:
            # Some WSL sessions lose the binfmt entry while the interop server remains available.
            if (exc.errno != errno.ENOEXEC or not os.environ.get('WSL_INTEROP') or
                    Path('/proc/sys/fs/binfmt_misc/WSLInterop').exists()):
                raise
            subprocess.run(['wsl-interop', *command], executable='/init', **options)
    except (OSError, subprocess.SubprocessError) as exc:
        reason = getattr(exc, 'strerror', None) or type(exc).__name__
        print(f'Windows 完成通知发送失败（{reason}）。', file=sys.stderr, flush=True)


def notify_preparation_complete(root):
    address = os.environ.get(SOCKET_ENV)
    if not address:
        show_windows_notification()
        return

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
            sender.setblocking(False)
            sender.sendto(COMPLETE, str(root / address))
    except OSError as exc:
        print(f'无法把完成通知交给 WSL 宿主（{exc.strerror}）。', file=sys.stderr, flush=True)


def run_container_shell(command):
    # The project directory is already mounted into Docker. Send only a fixed
    # completion signal across it and run PowerShell on the WSL host.
    with ExitStack() as cleanup:
        try:
            directory = cleanup.enter_context(
                tempfile.TemporaryDirectory(prefix='prepare-notify-', dir=Path.cwd() / '.docker-state'))
            address = str(Path(directory).relative_to(Path.cwd()) / 'signal.sock')
            listener = cleanup.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM))
            listener.bind(address)
            listener.settimeout(0.2)
        except OSError as exc:
            print(f'无法启用 Windows 完成通知（{exc.strerror}）。', file=sys.stderr, flush=True)
            return subprocess.call(command)

        with subprocess.Popen(command, env={**os.environ, SOCKET_ENV: address}) as shell:
            while True:
                returncode = shell.poll()
                try:
                    message = listener.recv(32)
                except socket.timeout:
                    if returncode is not None:
                        return returncode if returncode >= 0 else 128 - returncode
                else:
                    if message == COMPLETE:
                        show_windows_notification()


if __name__ == '__main__':
    sys.exit(run_container_shell(sys.argv[1:]))
