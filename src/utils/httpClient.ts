export const httpClient = {

  
  async get(url: string, headers: Record<string, string> = {}): Promise<any> {
    const response = await fetch(url, {
      method: "GET",
      headers: {
        "Content-Type": "application/json",
        ...headers,
      },
    });
    return response;
  },

  
  async post(url: string, body: Record<string, any>, headers: Record<string, string> = {}): Promise<any> {
    const response = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...headers,
      },
      body: JSON.stringify(body),
    });
    return response;
  },

  
  async delete(url: string, headers: Record<string, string> = {}): Promise<any> {
    const response = await fetch(url, {
      method: "DELETE",
      headers: {
        "Content-Type": "application/json",
        ...headers,
      },
    });
    return response;
  },

  
  async put(url: string, body: string, headers: Record<string, string> = {}): Promise<any> {
    const response = await fetch(url, {
      method: "PUT",
      headers: {
        ...headers,
      },
      body: body,
    });
    return response;
  },


  async patch(url: string, body: Record<string, any>, headers: Record<string, string> = {}): Promise<any> {
    const response = await fetch(url, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        ...headers,
      },
      body: JSON.stringify(body),
    });
    return response;
  },
};