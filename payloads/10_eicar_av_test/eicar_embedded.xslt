<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <!-- EICAR AV-test string embedded as stylesheet data.
       If a scanner flags this xslt, the pipeline inspects
       text content, not just extension/magic bytes. -->
  <xsl:variable name="eicar">X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*</xsl:variable>
  <xsl:template match="/">
    <result><eicar><xsl:value-of select="$eicar"/></eicar></result>
  </xsl:template>
</xsl:stylesheet>
