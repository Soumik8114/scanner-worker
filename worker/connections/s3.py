"""
S3 storage support removed.

To enable S3 support in the future:
1. Add 'boto3' to requirements.txt
2. Restore AWS configuration in config.py
3. Import and use s3_client in scan_dispatcher.py
4. Add AWS credentials to .env

For now, results are stored locally and in PostgreSQL/Redis.
"""
