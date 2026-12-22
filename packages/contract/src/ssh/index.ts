// SPDX-License-Identifier: Apache-2.0
/** SSH codecs and the `pp` sign request (plan SB6): one implementation the approvals and vault Workers both call. */
export { SshReader, readSshString } from "./wire.js";
export { SIGN_LIMITS, SIGN_PURPOSES, SSH_SIGN_ALGORITHMS, isSshSignAlgorithm, type SignLimits, type SignPurpose, type SshSignAlgorithm } from "./limits.js";
export { ECDSA_CURVES, parsePublicKeyBlob, sshFingerprint, type EcdsaKeyType, type SshPublicKey } from "./keys.js";
export { SSH2_MSG_USERAUTH_REQUEST, USERAUTH_METHODS, parseUserauthRequest, type UserauthExpected, type UserauthMethod, type UserauthRequest } from "./userauth.js";
export { SSHSIG_HASHES, SSHSIG_PREAMBLE, parseSshsigSignedData, type SshsigHash, type SshsigSignedData } from "./sshsig.js";
export { verifyBind, type SessionBind } from "./session-bind.js";
export { GIT_MESSAGE_MAX, gitMessageText, parseGitObject, type GitMessage, type GitObject } from "./git-object.js";
export {
  SIGN_REQUEST_DOMAIN,
  checkLoginRequest,
  checkSignRequest,
  isCheckedSignFacts,
  isReadSignRequest,
  readSignRequest,
  signRequestBytes,
  signRequestDigestHex,
  type CheckSignRequestResult,
  type LoginFacts,
  type ReadSignRequestResult,
  type SignBind,
  type SignFacts,
  type SignRepo,
  type SignRequest,
  type SignSshsig,
  type SshKeyFacts,
  type SshsigFacts,
  type SshsigHashOnlyFacts,
  type SshsigMessageFacts,
} from "./sign-request.js";
export { SSHSIG_HASH_ONLY_WARNING, SSH_LOGIN_NOT_HOSTBOUND_WARNING, buildSignDisplay, type SignDisplay } from "./display.js";
