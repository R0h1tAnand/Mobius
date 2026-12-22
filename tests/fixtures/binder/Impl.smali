.class public Lcom/example/Impl;
.super Lcom/example/IService$Stub;

.method public wipe()V
    .registers 3
    const-string v0, "com.example.STRONG"
    const-string v1, "denied"
    invoke-virtual {p0, v0, v1}, Lcom/example/Impl;->enforceCallingPermission(Ljava/lang/String;Ljava/lang/String;)V
    return-void
.end method
