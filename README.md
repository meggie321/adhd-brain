# ADHD 脑力训练站

使用浏览器打开 `index.html` 即可体验本地版。在线版使用 Cloudflare Pages 和 D1。

在线版地址：https://adhd.aicreatehome.com

## Cloudflare Pages

1. 在 `cloudflare-adhd/wrangler.toml` 填写 D1 数据库 ID。新建数据库时，按顺序应用 `drizzle` 中的迁移。
2. 在 Pages 项目中将 `ADMIN_PIN` 配置为 Secret。
3. 在仓库根目录运行 `node scripts/build-adhd-cloudflare-pages.mjs`，部署目录为 `cloudflare-adhd/dist`。
