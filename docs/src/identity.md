# The life of an identity

An Anchor identity begins with an **inception**. The inception defines the
initial control keys, how many must sign to authorize an action, and a
cryptographic commitment to the next control key set. Anchor derives the
identity ID from this configuration and verifies that the initial keys signed
it. The ID stays the same as the identity changes and can be expressed as a
`did:feron` identifier.

Every subsequent event names the identity, gives its next sequence number, and
references the previous signed event. Anchor checks those links and the required
signatures before applying the action.

## Devices and control keys

A controller can authorize a device key and revoke it later. The device key is
recorded in the identity state. Changing that device authorization requires
signatures from the identity's control keys.

Control keys change through **pre-rotation**. For example, Alice starts with
control key A and a commitment to the key set containing B. To rotate, she
reveals that key set, signs the rotation with B, and includes a commitment to a
future key set containing C. Anchor checks that the revealed set matches the
existing commitment and that the signatures satisfy its threshold. B then
controls the identity. The same rule applies to key sets with multiple keys and
higher signature thresholds.

A controller can also deactivate the identity. Once deactivated, the identity
rejects further events.

## Credential-signing keys

The control keys can authorize and revoke dedicated assertion keys. Anchor
publishes these keys under `assertionMethod` in the DID document. Use separate
key material for assertion, control, and device keys. The assertion method
ID is derived from the public key and survives control-key rotation. Credential
signers can use this ID as the JWT `kid`. An assertion key can also sign the
on-ledger commitment for a credential. Anchor checks that the key is authorized
immediately before the commitment in the identity's event sequence. Credential
revocation requires control-key authorization.

For routine assertion-key rollover, authorize a new key, switch signing to it,
and leave the previous public key authorized until its credentials expire.
Revoke a compromised key immediately. Once revoked, its method is absent from
the current DID document.

## KERI influence

Anchor's identity model draws heavily on Key Event Receipt Infrastructure
(KERI). The main influences are inception as the basis for a stable identifier,
a linked history of signed events, and pre-rotation as a way to commit to future
control keys before they take effect. Anchor defines its own event format and
uses a CometBFT ledger to agree on event order and commit to current identity
state.
