import hashlib

import pysilentpayments as sp


def example_key(name: str) -> sp.Secret:
    # Never derive real keys like this: take them from your wallet.
    return sp.Secret(hashlib.sha256(name.encode()).digest())


scan_key = example_key("scan")
spend_key = example_key("spend")

# Label 1 for a public address, and the change label for your own change.
receiver = sp.Receiver(scan_key, spend_key.public_key(), "sp", labels=(sp.CHANGE_LABEL_M, 1))
print(receiver.address())
print(receiver.address(1))

sender_key = example_key("sender")
# A taproot output of the sender, whose output key is that of sender_key.
spent = sp.Outpoint("f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16", 0)
spent_script = b"\x51\x20" + sender_key.public_key()[1:]

recipient = sp.SilentPaymentAddress.decode(str(receiver.address(1)), hrp="sp")
(output_key,) = sp.create_outputs([sp.SenderInput(spent, spent_script, sender_key)], [recipient])
output_script = b"\x51\x20" + output_key

# The input and its witness as they appear in the block. The 64 bytes stand
# for the signature, which scanning does not read.
transaction = sp.Transaction(
    inputs=(sp.TxInput(spent, spent_script, witness=(bytes(64),)),),
    outputs=(output_script,),
)
(found,) = receiver.scan(transaction)
assert found.output == output_key
assert found.label == 1

tweak_data = transaction.tweak_data()
assert tweak_data is not None

t_k, candidates = receiver.candidate_outputs(tweak_data, k=0)
assert candidates[output_key] == 1
