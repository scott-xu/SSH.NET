#if NETFRAMEWORK || NET11_0_OR_GREATER
#pragma warning disable SYSLIB5006 // Type is for evaluation purposes only and is subject to change or removal in future updates. Suppress this diagnostic to proceed.
using System;
using System.Security.Cryptography;

namespace Renci.SshNet.Security
{
    internal sealed partial class KeyExchangeMLKem768X25519Sha256
    {
        private sealed class BclCompositeMLKemImpl : Impl
        {
            private CompositeMLKem _mlkem;

            public override byte[] GenerateClientPublicKey()
            {
                _mlkem = CompositeMLKem.GenerateKey(CompositeMLKemAlgorithm.MLKem768WithX25519);
                return _mlkem.ExportEncapsulationKey();
            }

            public override byte[] CalculateAgreement(byte[] serverPublicKey)
            {
                var mlkemSecret = new byte[CompositeMLKemAlgorithm.MLKem768WithX25519.SharedSecretSizeInBytes];
                _mlkem.Decapsulate(serverPublicKey.AsSpan(0, CompositeMLKemAlgorithm.MLKem768WithX25519.CiphertextSizeInBytes), mlkemSecret);
                return mlkemSecret;
            }

            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    _mlkem?.Dispose();
                }

                base.Dispose(disposing);
            }
        }
    }
}
#pragma warning restore SYSLIB5006 // Type is for evaluation purposes only and is subject to change or removal in future updates. Suppress this diagnostic to proceed.
#endif
