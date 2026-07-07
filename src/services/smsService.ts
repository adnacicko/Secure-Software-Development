import { httpClient } from "../utils/httpClient";
import { config } from "../config";

export async function sendSmsVerificationCode(
  phoneNumber: string,
  code: string
): Promise<boolean> {
  try {
    const url = `https://${config.infobip.baseUrl}/sms/2/text/advanced`;

    const body = {
      messages: [
        {
          from: config.infobip.sender,
          destinations: [{ to: phoneNumber }],
          text: `Your verification code is: ${code}. Valid for 10 minutes.`,
        },
      ],
    };

    const response = await httpClient.post(url, body, {
      Authorization: `App ${config.infobip.apiKey}`,
      Accept: "application/json",
    });

    if (response.ok) {
      console.log(`SMS successfully sent to ${phoneNumber}`);
      return true;
    } else {
      console.error(`Error sending SMS: ${response.status}`);
      return false;
    }
  } catch (error) {
    console.error("SMS service error:", error);
    return false;
  }
}