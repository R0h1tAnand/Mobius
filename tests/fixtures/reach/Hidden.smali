.class public Lcom/example/Hidden;
.super Landroid/app/Activity;

.method public submit(Landroid/view/View;)V
    .registers 3
    const-string v0, "x"
    invoke-static {v0}, Lcom/example/Native;->copy(Ljava/lang/String;)V
    invoke-static {}, Lcom/example/Native;->missing()V
    return-void
.end method
