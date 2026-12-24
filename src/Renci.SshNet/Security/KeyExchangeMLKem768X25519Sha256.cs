using System.Globalization;
using System.Linq;
using System.Security.Cryptography;

using Org.BouncyCastle.Crypto.Parameters;

using Renci.SshNet.Common;
using Renci.SshNet.Messages.Transport;

namespace Renci.SshNet.Security
{
    internal sealed partial class KeyExchangeMLKem768X25519Sha256 : KeyExchangeECCurve25519
    {
#if NETFRAMEWORK || NET11_0_OR_GREATER
#pragma warning disable SYSLIB5006 // Type is for evaluation purposes only and is subject to change or removal in future updates. Suppress this diagnostic to proceed.
        private BclCompositeMLKemImpl _compositeMLKemImpl;
#pragma warning restore SYSLIB5006 // Type is for evaluation purposes only and is subject to change or removal in future updates. Suppress this diagnostic to proceed.
#endif
        private Impl _mlkemImpl;

        /// <summary>
        /// Gets algorithm name.
        /// </summary>
        public override string Name
        {
            get { return "mlkem768x25519-sha256"; }
        }

        /// <summary>
        /// Gets the size, in bits, of the computed hash code.
        /// </summary>
        /// <value>
        /// The size, in bits, of the computed hash code.
        /// </value>
        protected override int HashSize
        {
            get { return 256; }
        }

        /// <inheritdoc/>
        protected override void Initialize()
        {
#if NETFRAMEWORK || NET11_0_OR_GREATER
#pragma warning disable SYSLIB5006 // Type is for evaluation purposes only and is subject to change or removal in future updates. Suppress this diagnostic to proceed.
            if (CompositeMLKem.IsAlgorithmSupported(CompositeMLKemAlgorithm.MLKem768WithX25519))
            {
                _compositeMLKemImpl = new BclCompositeMLKemImpl();
            }
            else
#pragma warning restore SYSLIB5006 // Type is for evaluation purposes only and is subject to change or removal in future updates. Suppress this diagnostic to proceed.
#endif
            {
                if (MLKem.IsSupported)
                {
                    _mlkemImpl = new BclMLKemImpl();
                }
                else
                {
                    _mlkemImpl = new MLKemBouncyCastleImpl();
                }

                base.Initialize();
            }
        }

        /// <inheritdoc/>
        protected override void StartImpl()
        {
            Session.RegisterMessage("SSH_MSG_KEX_HYBRID_REPLY");

            Session.KeyExchangeHybridReplyMessageReceived += Session_KeyExchangeHybridReplyMessageReceived;

#if NETFRAMEWORK || NET11_0_OR_GREATER
            if (_compositeMLKemImpl != null)
            {
                _clientExchangeValue = _compositeMLKemImpl.GenerateClientPublicKey();
            }
            else
#endif
            {
                var mlkem768PublicKey = _mlkemImpl.GenerateClientPublicKey();

                var x25519PublicKey = _impl.GenerateClientPublicKey();

                _clientExchangeValue = mlkem768PublicKey.Concat(x25519PublicKey);
            }

            SendMessage(new KeyExchangeHybridInitMessage(_clientExchangeValue));
        }

        /// <inheritdoc/>
        protected override void FinishImpl()
        {
            Session.KeyExchangeHybridReplyMessageReceived -= Session_KeyExchangeHybridReplyMessageReceived;
        }

        /// <summary>
        /// Hashes the specified data bytes.
        /// </summary>
        /// <param name="hashData">The hash data.</param>
        /// <returns>
        /// The hash of the data.
        /// </returns>
        protected override byte[] Hash(byte[] hashData)
        {
            return SHA256.HashData(hashData);
        }

        private void Session_KeyExchangeHybridReplyMessageReceived(object sender, MessageEventArgs<KeyExchangeHybridReplyMessage> e)
        {
            var message = e.Message;

            // Unregister message once received
            Session.UnRegisterMessage("SSH_MSG_KEX_HYBRID_REPLY");

            HandleServerHybridReply(message.KS, message.SReply, message.Signature);

            // When SSH_MSG_KEX_HYBRID_REPLY received key exchange is completed
            Finish();
        }

        /// <summary>
        /// Handles the server hybrid reply message.
        /// </summary>
        /// <param name="hostKey">The host key.</param>
        /// <param name="serverExchangeValue">The server exchange value.</param>
        /// <param name="signature">The signature.</param>
        private void HandleServerHybridReply(byte[] hostKey, byte[] serverExchangeValue, byte[] signature)
        {
            _serverExchangeValue = serverExchangeValue;
            _hostKey = hostKey;
            _signature = signature;

#if NETFRAMEWORK || NET11_0_OR_GREATER
#pragma warning disable SYSLIB5006 // Type is for evaluation purposes only and is subject to change or removal in future updates. Suppress this diagnostic to proceed.
            if (serverExchangeValue.Length != CompositeMLKemAlgorithm.MLKem768WithX25519.CiphertextSizeInBytes)

#pragma warning restore SYSLIB5006 // Type is for evaluation purposes only and is subject to change or removal in future updates. Suppress this diagnostic to proceed.
#else
            if (serverExchangeValue.Length != MLKemAlgorithm.MLKem768.CiphertextSizeInBytes + X25519PublicKeyParameters.KeySize)

#endif
            {
                throw new SshConnectionException(
                    string.Format(CultureInfo.CurrentCulture, "Bad S_Reply length: {0}.", serverExchangeValue.Length),
                    DisconnectReason.KeyExchangeFailed);
            }

            byte[] agreement;
#if NETFRAMEWORK || NET11_0_OR_GREATER

            if (_mlkemImpl != null)
            {
                agreement = _mlkemImpl.CalculateAgreement(serverExchangeValue);
            }
            else
#endif
            {
                var mlkemSecret = _mlkemImpl.CalculateAgreement(serverExchangeValue);
                var x25519Agreement = _impl.CalculateAgreement(serverExchangeValue.Take(MLKemAlgorithm.MLKem768.CiphertextSizeInBytes, X25519PublicKeyParameters.KeySize));
                agreement = mlkemSecret.Concat(x25519Agreement);
            }

            SharedKey = SHA256.HashData(agreement);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _mlkemImpl?.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
