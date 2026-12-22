import hashlib

def sha(name):
    return hashlib.sha256(open(name, "rb").read()).hexdigest()

print("original :", sha("member_statement.csv")[:32])
print("decrypted:", sha("decrypted_member_statement.csv")[:32])
print("identical:", sha("member_statement.csv") == sha("decrypted_member_statement.csv"))
