.class public Lcom/example/Main;
.super Landroid/app/Activity;

.method protected onCreate(Landroid/os/Bundle;)V
    .registers 3
    const-class v0, Lcom/example/Hidden;
    return-void
.end method

.method protected onResume()V
    .registers 2
    const/4 v0, 0x0
    invoke-virtual {v0, v0}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;
    return-void
.end method
