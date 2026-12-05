// SSHBoss automation client for .NET.
//
// SSHBoss ships as one native application with no command line. The running
// window publishes an authenticated loopback endpoint for the length of its
// run, and this client speaks it:
//
//   1. read <config dir>/.instance-ipc  ->  "<loopback addr> <64-hex token>"
//   2. send one line:  REQUEST <token> <base64(utf8 envelope)>
//      where the envelope is {"method":"GET|POST","path":"/api/...","body":...}
//   3. read one line:  OK <status> <base64(utf8 payload)>
//
// The channel carries the envelopes the window sends, so it reaches what the
// page reaches and no more.
//
// `tools/windows_automation_smoke.ps1` compiles this file in a throwaway
// console project and calls it against a live window in the Windows workflow;
// the transport is covered by Rust cases in crates/sshboss-platform and the
// envelope rules by a case in crates/sshboss-service.

using System;
using System.Buffers.Text;
using System.IO;
using System.Net.Sockets;
using System.Text;

namespace SshBoss.Automation
{
    public sealed class AutomationReply
    {
        public int Status { get; init; }
        public string PayloadJson { get; init; } = "";
    }

    public static class AutomationClient
    {
        /// <summary>Largest envelope the channel accepts, matching the service.</summary>
        public const int MaxEnvelopeBytes = 1 << 20;

        public static AutomationReply Send(string configDir, string method, string path, string bodyJson = "null")
        {
            if (path == null || !path.StartsWith("/api/", StringComparison.Ordinal))
            {
                throw new ArgumentException("Automation requests address the local API only (/api/...).", nameof(path));
            }
            var methodUpper = (method ?? "").ToUpperInvariant();
            if (methodUpper != "GET" && methodUpper != "POST")
            {
                throw new ArgumentException("An automation request must use GET or POST.", nameof(method));
            }

            var envelope = "{\"method\":\"" + methodUpper + "\",\"path\":\"" + Escape(path) + "\",\"body\":" + bodyJson + "}";
            var envelopeBytes = Encoding.UTF8.GetBytes(envelope);
            if (envelopeBytes.Length > MaxEnvelopeBytes)
            {
                throw new ArgumentException("An automation request must be 1 MiB or smaller.", nameof(bodyJson));
            }

            var (host, port, token) = ReadEndpoint(configDir);
            using var client = new TcpClient();
            client.Connect(host, port);
            client.ReceiveTimeout = 60000;
            client.SendTimeout = 30000;
            using var stream = client.GetStream();

            var wire = "REQUEST " + token + " " + Convert.ToBase64String(envelopeBytes) + "\n";
            var wireBytes = Encoding.UTF8.GetBytes(wire);
            stream.Write(wireBytes, 0, wireBytes.Length);
            stream.Flush();

            using var reader = new StreamReader(stream, new UTF8Encoding(false));
            var statusLine = reader.ReadLine();
            if (statusLine == null)
            {
                throw new IOException("The instance did not answer; check that the token in the endpoint file is current.");
            }
            if (statusLine == "ERR unsupported") throw new NotSupportedException("This build has no automation channel.");
            if (statusLine == "ERR bad-envelope") throw new IOException("The instance refused the envelope as unreadable.");
            if (!statusLine.StartsWith("OK ", StringComparison.Ordinal))
            {
                throw new IOException("Unexpected reply: " + statusLine);
            }
            // The reply is one line: `OK <status> <base64 payload>`. Base64 has
            // no spaces, so the third field is the whole payload and there is
            // nothing left to read.
            var fields = statusLine.Split(' ');
            if (fields.Length < 3 || fields[0] != "OK")
            {
                throw new IOException("Unexpected reply: " + statusLine);
            }
            return new AutomationReply
            {
                Status = int.Parse(fields[1], System.Globalization.CultureInfo.InvariantCulture),
                PayloadJson = Encoding.UTF8.GetString(Convert.FromBase64String(fields[2])),
            };
        }

        private static (string Host, int Port, string Token) ReadEndpoint(string configDir)
        {
            var path = Path.Combine(configDir, ".instance-ipc");
            if (!File.Exists(path)) throw new IOException("SSHBoss is not running for this configuration directory.");
            var parts = File.ReadAllText(path).Trim().Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2 || parts[1].Length != 64)
            {
                throw new IOException("The endpoint record is not one this client can use.");
            }
            var address = parts[0];
            var separator = address.LastIndexOf(':');
            if (separator <= 0) throw new IOException("The published endpoint is not an address and port.");
            var host = address.Substring(0, separator).Trim('[', ']');
            if (host != "127.0.0.1" && host != "::1")
            {
                throw new IOException("The published endpoint is not a loopback address.");
            }
            return (host, int.Parse(address.Substring(separator + 1), System.Globalization.CultureInfo.InvariantCulture), parts[1]);
        }

        private static string Escape(string value)
        {
            return value.Replace("\\", "\\\\").Replace("\"", "\\\"");
        }
    }
}
