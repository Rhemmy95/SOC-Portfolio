# Paste as an Authentik OAuth2 scope mapping used only by the IRIS provider.
# Set the scope name to covain_iris and request it on the IRIS client.
def claims(request):
    user = request.user
    alias = "cv-" + str(user.uuid).replace("-", "")[:20]
    return {"covain_account": alias, "covain_mail": alias+"@covain.example"}

# In the Authentik expression editor append this final line outside the function
# return claims(request)
