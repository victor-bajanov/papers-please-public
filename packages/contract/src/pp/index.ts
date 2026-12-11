// SPDX-License-Identifier: Apache-2.0
/** The `pp` encodings (clients/pp/PROTOCOL.md; phase 4b plan D5). */
export { b64Decode, b64Encode, b64urlDecode, b64urlEncode, compareUtf8, concat, hex, lp, opt, sha256, u32, u64, utf8 } from "./bytes.js";
export { parseStrictJson, type StrictJsonResult } from "./json.js";
export { P256_ORDER, isP256Point } from "./point.js";
export { DEVICE_ID_PATTERN, SERVER_KEY_ID_PATTERN, deviceIdOf, fingerprintOf, isDeviceId, isServerKeyId, serverKeyIdOf } from "./device-id.js";
export {
  ALLOW_LISTED_ENV,
  ENV_NAME_MAX,
  REFUSED_ENV_EXACT,
  REFUSED_ENV_PREFIXES,
  isAllowListedEnvName,
  isEnvName,
  isRefusedEnvName,
} from "./names.js";
export {
  ASSURANCES,
  BINDING_LIMITS,
  PLATFORMS,
  RESERVED_PROVIDER_NAMES,
  isDeviceName,
  isValidatedBinding,
  validateBinding,
  type Assurance,
  type Binding,
  type BindingContext,
  type BindingEntry,
  type BindingRefusal,
  type BindingResult,
  type Platform,
  type ValidateBindingOptions,
} from "./binding.js";
export {
  RELEASE_SET_DOMAIN,
  REQUEST_DOMAIN,
  SESSION_DOMAIN,
  canonicalRequestBytes,
  recipientKeyBytes,
  releaseSetRefOf,
  requestDigestHex,
  sessionRefOf,
  type ReleaseSetEntry,
} from "./digest.js";
export * from "./wire.js";
export { q } from "./quote.js";
export { DISPLAY_REFUSAL_CODES, buildDeviceDisplay, encodeField, type DeviceDisplayResult, type DeviceLabel, type DisplayRefusalCode } from "./display.js";
export { DEVICE_REQUEST_ERRORS, SIGNATURE_WINDOW_SECONDS, contentDigestOf, isCanonicalAuthority, signatureBase, signatureParams, verifyDeviceRequest, type DeviceRequestError, type DeviceRequestHeaders, type VerifyDeviceRequestArgs, type VerifyDeviceRequestResult } from "./signature.js";
export { sealBase, type Sealed } from "./hpke.js";
export { RELEASE_INFO_DOMAIN, RELEASE_SIGNATURE_DOMAIN, VALUE_AAD_DOMAIN, releaseInfo, releaseSignatureMessage, signRelease, valueAad, verifyReleaseSignature, type ReleaseSignedValue } from "./release.js";
