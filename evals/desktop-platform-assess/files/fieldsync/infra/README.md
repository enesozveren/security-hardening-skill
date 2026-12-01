# Infrastructure notes

- `s3.tf`
  - `fieldsync-assets-prod` holds the public static assets (app icons, release notes images, the help-site bundle). It is **intentionally world-readable through CloudFront only**: the bucket itself blocks all public access and its policy grants `s3:GetObject` to the CloudFront distribution via Origin Access Control (OAC). Nothing sensitive is ever written here.
  - `fieldsync-uploads-prod` holds technician photos and signed sign-off documents. It must stay private.
- `iam.tf`: the API task role and the release publisher role.
- `rds.tf` / `network.tf`: PostgreSQL and the security groups. The public ALB accepts HTTPS from anywhere; everything else is internal.
- State is stored remotely (S3 backend with locking), never in the repo.
