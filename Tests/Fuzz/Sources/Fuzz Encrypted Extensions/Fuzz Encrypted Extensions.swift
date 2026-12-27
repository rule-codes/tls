import Fuzz_Support

@c(LLVMFuzzerTestOneInput)
public func fuzz(_ data: UnsafePointer<UInt8>?, _ size: Int) -> CInt {
    unsafe Fuzz.run(.encryptedExtensions, data, size)
}
