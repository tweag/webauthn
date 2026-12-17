{-# LANGUAGE RecordWildCards #-}

module PublicKeySpec
  ( spec,
  )
where

import Codec.Serialise (deserialiseOrFail, serialise)
import Codec.Serialise.Properties (serialiseIdentity)
import Control.Monad (when)
import qualified Crypto.WebAuthn.Cose.Internal.Verify as Cose
import qualified Crypto.WebAuthn.Cose.PublicKey as Cose
import qualified Crypto.WebAuthn.Cose.PublicKeyWithSignAlg as Cose
import qualified Crypto.WebAuthn.Cose.SignAlg as Cose
import qualified Data.ByteString as BS
import qualified Data.ByteString.Lazy as LBS
import Data.Either (isLeft)
import Data.Foldable (for_)
import qualified Spec.Key as Key
import Spec.Types ()
import Spec.Util (runSeededMonadRandom)
import Test.Hspec (SpecWith, it, shouldBe, shouldSatisfy)
import Test.QuickCheck (Testable (property))
import Test.QuickCheck.Instances.ByteString ()

spec :: SpecWith ()
spec = do
  it "CosePublicKey roundtrip" $
    property (serialiseIdentity @Cose.CosePublicKey)

  it "PublicKey X509 roundtrip" $
    property prop_x509PublicKeyRoundtrip

  it "Created signatures can be validated" $
    property prop_signverify

  it "uses the RFC 9964 algorithm identifiers" $
    for_ [(Cose.MLDSA44, -48), (Cose.MLDSA65, -49), (Cose.MLDSA87, -50)] $ \(params, label) -> do
      Cose.fromCoseSignAlg (Cose.CoseSignAlgMLDSA params) `shouldBe` (label :: Int)
      Cose.toCoseSignAlg label `shouldBe` Right (Cose.CoseSignAlgMLDSA params)

  when Cose.mlDSAEnabled $ do
    it "rejects a public key paired with a different algorithm or parameter set" $ do
      let raw = Cose.PublicKeyMLDSA Cose.MLDSA44 $ Cose.MLDSAKeyBytes $ BS.replicate 1312 0
      key <- either (fail . show) pure $ Cose.checkPublicKey raw
      for_ [Cose.CoseAlgorithmMLDSA65, Cose.CoseAlgorithmEdDSA] $ \alg ->
        Cose.makePublicKeyWithSignAlg key alg `shouldSatisfy` isLeft

    it "requires a canonical public AKP key with the exact key size" $ do
      -- {1: 7, 3: -48, -1: pub}
      let header = [0xa3, 1, 7, 3, 0x38, 47, 0x20]
          encodeKey fields size = LBS.pack fields <> serialise (BS.replicate size 0)
          decodeKey = deserialiseOrFail @Cose.CosePublicKey
          valid = encodeKey header 1312
      fmap serialise (decodeKey valid) `shouldBe` Right valid
      for_
        [ encodeKey header 1311,
          encodeKey header 1313,
          encodeKey [0xa3, 1, 1, 3, 0x38, 47, 0x20] 1312, -- OKP
          encodeKey [0xa3, 1, 7, 3, 0x38, 48, 0x20] 1312, -- ML-DSA-65
          encodeKey [0xa3, 1, 7, 3, 0x38, 47, 0x21] 1312, -- private field
          encodeKey [0xa3, 1, 7, 3, 0x39, 0, 47, 0x20] 1312, -- nonminimal alg
          encodeKey [0xa4, 1, 7, 3, 0x38, 47, 0x20] 1312 <> LBS.pack [0x21, 0x40] -- extra field
        ]
        $ \bytes -> decodeKey bytes `shouldSatisfy` isLeft

prop_x509PublicKeyRoundtrip :: Cose.PublicKey -> Bool
prop_x509PublicKeyRoundtrip (Cose.PublicKey pubKey) =
  case Cose.fromX509 (Key.toX509 pubKey) of
    Right (Cose.PublicKey pubKey')
      | pubKey == pubKey' -> True
      | otherwise -> False
    Left _ -> False

prop_signverify :: Integer -> Key.KeyPair -> BS.ByteString -> Bool
prop_signverify seed Key.KeyPair {..} msg = do
  let signAlg = Cose.signAlg cosePubKey
      sig = runSeededMonadRandom seed $ Key.sign signAlg privKey msg
      valid = Cose.verify cosePubKey (Cose.Message msg) (Cose.Signature sig)
   in case valid of
        Left _ -> False
        Right () -> True
