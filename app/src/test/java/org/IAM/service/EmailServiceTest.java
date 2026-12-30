package org.IAM.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;

class EmailServiceTest {
	private final JavaMailSender sender = mock(JavaMailSender.class);
	private final EmailService service = new EmailService(sender, "iam@example.com");

	// POST /api/v1/auth/forgot-password
	@Test
	void send_deliversMessageWithConfiguredSender() {
		service.send("alex@example.com", "Reset", "Code 012345");

		var message = ArgumentCaptor.forClass(SimpleMailMessage.class);
		verify(sender).send(message.capture());
		assertEquals("iam@example.com", message.getValue().getFrom());
		assertArrayEquals(new String[]{"alex@example.com"}, message.getValue().getTo());
		assertEquals("Reset", message.getValue().getSubject());
		assertEquals("Code 012345", message.getValue().getText());
	}

	@Test
	void send_propagatesDeliveryFailure() {
		doThrow(new MailSendException("Unavailable")).when(sender).send(any(SimpleMailMessage.class));
		assertThrows(MailSendException.class, () -> service.send("alex@example.com", "Reset", "Code 012345"));
	}
}
