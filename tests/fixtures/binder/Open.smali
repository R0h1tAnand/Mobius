.class public Lcom/example/OpenBinder;
.super Landroid/os/Binder;

.method protected onTransact(ILandroid/os/Parcel;Landroid/os/Parcel;I)Z
    .registers 6
    invoke-virtual {p2}, Landroid/os/Parcel;->readString()Ljava/lang/String;
    const/4 v0, 0x1
    return v0
.end method
