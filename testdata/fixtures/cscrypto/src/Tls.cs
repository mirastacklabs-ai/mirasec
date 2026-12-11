using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;

namespace Fixture
{
    public class Tls
    {
        public void Client(NetworkStream net, string host)
        {
            using var ssl = new SslStream(net, false); // mirasec:expect TLS-KEX-LIBRARY-DEFAULT
            ssl.AuthenticateAsClient(host);
        }

        public SslClientAuthenticationOptions Options(string host)
        {
            return new SslClientAuthenticationOptions // mirasec:expect TLS-KEX-LIBRARY-DEFAULT
            {
                TargetHost = host,
                EnabledSslProtocols = SslProtocols.Tls13,
            };
        }

        public SslServerAuthenticationOptions ServerOptions()
        {
            return new SslServerAuthenticationOptions(); // mirasec:expect TLS-KEX-LIBRARY-DEFAULT
        }
    }
}
