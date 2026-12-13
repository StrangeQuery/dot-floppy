namespace Floppynet;

public enum DiskError
{
    /// <summary>The bytes are not a well-formed file of this format.</summary>
    Malformed,
    /// <summary>A newer or unknown format version.</summary>
    UnsupportedVersion,
    /// <summary>A key of a suite, or a stamp of a kind, that this reader does not implement. A newer reader may accept it.</summary>
    Unsupported,
    BadKey,
    BadSignature,
    BadStamp,
    /// <summary>Hops do not link up, or one is signed by a key that did not hold the disk.</summary>
    BrokenChain,
    /// <summary>The label is not attributable to a holder, or does not match what the chain carried.</summary>
    BadLabel,
    /// <summary>A hop's details, or the contents or label, differ from what the sender signed.</summary>
    Tampered,
    /// <summary>Only the current holder can do this.</summary>
    NotHolder,
    /// <summary>The disk is addressed to a different key.</summary>
    NotRecipient,
    /// <summary>Sealed, and the key given cannot open it.</summary>
    CannotOpen,
    /// <summary>Expected a disk in transit and got one at rest, or the reverse.</summary>
    WrongState,
    DiskFull,
    TooManyFiles,
    BadName,
    /// <summary>A README that is not empty and is not RTF.</summary>
    BadReadme,
}

public sealed class FloppynetException : Exception
{
    public DiskError Error { get; }

    public FloppynetException(DiskError error, string message) : base(message)
    {
        Error = error;
    }
}
