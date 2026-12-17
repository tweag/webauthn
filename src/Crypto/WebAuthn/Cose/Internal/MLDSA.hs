{-# LANGUAGE CPP #-}
{-# LANGUAGE ForeignFunctionInterface #-}

-- | Stability: internal
module Crypto.WebAuthn.Cose.Internal.MLDSA
  ( MLDSAParameterSet (..),
    mlDSAEnabled,
    publicKeySize,
    verify,
  )
where

import Data.Aeson (ToJSON)
import qualified Data.ByteString as BS
import Data.Text (Text)
import GHC.Generics (Generic)
#ifdef WITH_MLDSA
import Foreign.C.String (CString, withCString)
import Foreign.C.Types (CInt (CInt), CSize (CSize))
import System.IO.Unsafe (unsafePerformIO)
#endif

-- | Parameter sets for the Module-Lattice-Based Digital Signature Algorithm
-- ([FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)).
data MLDSAParameterSet = MLDSA44 | MLDSA65 | MLDSA87
  deriving (Eq, Show, Ord, Enum, Bounded, Generic, ToJSON)

-- | Whether this build includes the optional OpenSSL ML-DSA verifier.
mlDSAEnabled :: Bool
#ifdef WITH_MLDSA
mlDSAEnabled = True
#else
mlDSAEnabled = False
#endif

-- FIPS 204, Table 2
publicKeySize :: MLDSAParameterSet -> Int
publicKeySize MLDSA44 = 1312
publicKeySize MLDSA65 = 1952
publicKeySize MLDSA87 = 2592

verify :: MLDSAParameterSet -> BS.ByteString -> BS.ByteString -> BS.ByteString -> Either Text ()
#ifdef WITH_MLDSA
verify params key msg sig
  | BS.length sig /= signatureSize = Left "Invalid ML-DSA signature length"
  | otherwise = case verifyRaw name key msg sig of
      1 -> Right ()
      0 -> Left "ML-DSA signature invalid"
      _ -> Left "OpenSSL could not verify the ML-DSA signature"
  where
    (name, signatureSize) = case params of
      MLDSA44 -> ("ML-DSA-44", 2420)
      MLDSA65 -> ("ML-DSA-65", 3309)
      MLDSA87 -> ("ML-DSA-87", 4627)

-- Verification is deterministic. The C wrapper owns all temporary state,
-- only reads its inputs and retains no pointers after the call.
{-# NOINLINE verifyRaw #-}
verifyRaw :: String -> BS.ByteString -> BS.ByteString -> BS.ByteString -> CInt
verifyRaw name key msg sig = unsafePerformIO $
  withCString name $ \alg ->
    BS.useAsCStringLen key $ \(k, kl) ->
      BS.useAsCStringLen msg $ \(m, ml) ->
        BS.useAsCStringLen sig $ \(s, sl) ->
          c_verify alg k (fromIntegral kl) m (fromIntegral ml) s (fromIntegral sl)

foreign import ccall safe "webauthn_mldsa_verify"
  c_verify :: CString -> CString -> CSize -> CString -> CSize -> CString -> CSize -> IO CInt
#else
verify _ _ _ _ = Left "ML-DSA support is disabled"
#endif
