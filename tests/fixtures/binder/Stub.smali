.class public abstract Lcom/example/IService$Stub;
.super Landroid/os/Binder;
.implements Lcom/example/IService;

.method public onTransact(ILandroid/os/Parcel;Landroid/os/Parcel;I)Z
    .registers 6
    const-string v0, "com.example.IService"
    invoke-virtual {p2, v0}, Landroid/os/Parcel;->enforceInterface(Ljava/lang/String;)V
    invoke-virtual {p2}, Landroid/os/Parcel;->readInt()I
    invoke-virtual {p2}, Landroid/os/Parcel;->createByteArray()[B
    const/4 v0, 0x1
    return v0
.end method
