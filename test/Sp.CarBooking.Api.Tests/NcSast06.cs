namespace Sp.CarBooking.Api.Tests
{
    // NC-06 DO NOT MERGE: inert weak-encryption pattern so that CodeQL reports a security-severity >= 7.0 result.
    internal static class NcSast06
    {
        internal static byte[] Inert(byte[] data)
        {
            using var des = new System.Security.Cryptography.DESCryptoServiceProvider();
            return des.EncryptEcb(data, System.Security.Cryptography.PaddingMode.PKCS7);
        }
    }
}
